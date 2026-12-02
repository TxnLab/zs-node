/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/ratelimit"
	"github.com/TxnLab/zs-node/internal/tee"
)

// fakeCheckedProvider implements both tee.Provider and
// tee.StartupChecker.
type fakeCheckedProvider struct {
	checkErr error
	called   bool
	sawDone  bool
}

func (p *fakeCheckedProvider) Mode() string     { return config.TEEModeDstackTDX }
func (p *fakeCheckedProvider) BoundKey() string { return "age1x" }
func (p *fakeCheckedProvider) Refresh(context.Context) (inject.TEEEvidenceBundle, error) {
	return inject.TEEEvidenceBundle{}, nil
}
func (p *fakeCheckedProvider) CheckAvailable(ctx context.Context) error {
	p.called = true
	_, p.sawDone = ctx.Deadline()
	return p.checkErr
}

// fakeUncheckedProvider implements tee.Provider only — the stub-mode
// shape.
type fakeUncheckedProvider struct{}

func (p *fakeUncheckedProvider) Mode() string     { return config.TEEModeStub }
func (p *fakeUncheckedProvider) BoundKey() string { return "age1x" }
func (p *fakeUncheckedProvider) Refresh(context.Context) (inject.TEEEvidenceBundle, error) {
	return inject.TEEEvidenceBundle{}, nil
}

// The startup check has to be FATAL, and that is the property no test
// could reach while it was an inline block in runDaemon.
//
// The refresher's WarmUp only warns — correctly, since a transient mint
// failure must not down a node. If this check degraded to a warning
// too, an unmounted guest-agent socket would leave the node serving
// while advertising a TEE whose evidence every relying party rejects,
// with nothing in its own logs saying why.
func TestRunTEEStartupCheck(t *testing.T) {
	t.Run("a failing platform check is an error", func(t *testing.T) {
		p := &fakeCheckedProvider{checkErr: errors.New("socket absent")}
		err := runTEEStartupCheck(context.Background(), p)
		if err == nil {
			t.Fatal("runTEEStartupCheck = nil; the boot would continue past an unusable platform")
		}
		if !p.called {
			t.Error("CheckAvailable was never called")
		}
	})

	t.Run("a healthy platform passes", func(t *testing.T) {
		p := &fakeCheckedProvider{}
		if err := runTEEStartupCheck(context.Background(), p); err != nil {
			t.Errorf("runTEEStartupCheck = %v, want nil", err)
		}
		if !p.called {
			t.Error("CheckAvailable was never called")
		}
	})

	t.Run("the check is bounded", func(t *testing.T) {
		// A wedged guest agent must not hang the boot forever.
		p := &fakeCheckedProvider{}
		if err := runTEEStartupCheck(context.Background(), p); err != nil {
			t.Fatal(err)
		}
		if !p.sawDone {
			t.Error("CheckAvailable ran with no deadline")
		}
	})

	t.Run("a provider with no platform to probe is fine", func(t *testing.T) {
		// Stub mode on a laptop. Requiring StartupChecker of every
		// provider would make laptop dev need a TEE.
		if err := runTEEStartupCheck(context.Background(), &fakeUncheckedProvider{}); err != nil {
			t.Errorf("runTEEStartupCheck = %v, want nil for a provider with no check", err)
		}
	})
}

// The daemon's budget for the probe, pinned so it cannot drift into a
// private literal. The usage probe now has no budget in this package to pin —
// llm.UsageProbeGate owns both of its own — so this is the last boot gate the
// discipline applies to here.
func TestTEEStartupCheckTimeoutIsBounded(t *testing.T) {
	if teeStartupCheckTimeout <= 0 || teeStartupCheckTimeout > time.Minute {
		t.Errorf("teeStartupCheckTimeout = %v, want a positive value under a minute",
			teeStartupCheckTimeout)
	}
}

// The tests above prove runTEEStartupCheck is fatal. Nothing proved
// runDaemon CALLS it, or acts on the result — deleting the whole call
// site left every package green, because runDaemon is not executable
// from a test (main_zdr_test.go records the same limitation for the
// other boot gate).
//
// So the call site is asserted from the source, the way
// TestRunDaemon_NoOsExit already asserts a different property of this
// same file. It is a weaker check than executing it; it is much
// stronger than nothing, and the thing it protects — an unmounted
// guest-agent socket booting cleanly while the node advertises a TEE no
// relying party can accept — is exactly what the extraction was for.
func TestRunDaemon_ActsOnTheTEEStartupCheck(t *testing.T) {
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

	// Find `if err := runTEEStartupCheck(...); err != nil { ... }` and
	// confirm the body returns a non-zero exit code. A call whose error
	// is discarded, or whose branch returns 0, is the degradation this
	// exists to catch.
	//
	// THE ARGUMENTS ARE ASSERTED TOO, and that is not decoration. A
	// syntactic "is it called" check is satisfied by wrapping the whole
	// block in `if teeProvider.Mode() == config.TEEModeNvidiaCCTDX` — a
	// plausible refactor ("only the nvidia modes have a platform") that
	// leaves the call present, this test green, and dstack-tdx (the
	// only mode that implements StartupChecker) booting with an
	// unmounted socket. Pinning the argument identifiers is what makes
	// the check about the provider it actually guards.
	var called, returnsNonZero, rightArgs bool
	ast.Inspect(runDaemon, func(n ast.Node) bool {
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		assign, ok := ifStmt.Init.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			return true
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		ident, ok := call.Fun.(*ast.Ident)
		if !ok || ident.Name != "runTEEStartupCheck" {
			return true
		}
		called = true

		var args []string
		for _, a := range call.Args {
			if id, ok := a.(*ast.Ident); ok {
				args = append(args, id.Name)
			}
		}
		rightArgs = len(args) == 2 && args[0] == "driverCtx" && args[1] == "teeProvider"

		ast.Inspect(ifStmt.Body, func(b ast.Node) bool {
			ret, ok := b.(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				return true
			}
			if lit, ok := ret.Results[0].(*ast.BasicLit); ok && lit.Value != "0" {
				returnsNonZero = true
			}
			return true
		})
		return true
	})

	if !called {
		t.Fatal("runDaemon does not call runTEEStartupCheck inside an `if err := ...; err != nil` — " +
			"an unusable TEE platform would not stop the boot")
	}
	if !returnsNonZero {
		t.Error("runDaemon calls runTEEStartupCheck but its error branch does not return a " +
			"non-zero exit code — the check is no longer fatal")
	}
	if !rightArgs {
		t.Error("runTEEStartupCheck is not called as runTEEStartupCheck(driverCtx, teeProvider) — " +
			"it may be guarding something other than the configured provider")
	}

	// The call must be reached for EVERY provider, not gated behind a
	// mode test. Walk the statements enclosing it and refuse any
	// condition other than the `teeProvider != nil` guard.
	assertNotModeGated(t, runDaemon)
}

// TestTEECatalogWiring pins, from the source, the runDaemon lines that feed
// the Server's catalog to the TEE minter. runDaemon cannot run in a test,
// and deleting any of these left every package green:
//
//   - tee.AuxInputs.Models reads attestedCatalog.Load(). Without it the
//     node attests an empty catalog forever.
//   - attestedCatalog.Store(s) publishes the Server. Without it Load
//     always returns nil, with the same result.
//   - s.SetOnWeightsPublished(teeRefresher.Trigger) and
//     onEphemeralRotate(teeRefresher.Trigger) re-mint promptly. The
//     refresher's catalog poll would catch a missed weights publish within
//     about a minute. Without the rotation poke, a rotated key is re-bound
//     only when the refresher's next poll (15 s under dstack-tdx) or
//     scheduled mint notices it.
func TestTEECatalogWiring(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	var runDaemon *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "runDaemon" {
			runDaemon = fn
		}
	}
	if runDaemon == nil {
		t.Fatal("runDaemon not found in main.go — this invariant is now unpinned")
	}

	// The re-mint wiring runs only with a refresher: inverted, a non-TEE
	// node dereferences a nil *Refresher at boot and a TEE node skips its
	// boot re-mint.
	guarded := map[string]bool{}
	ast.Inspect(runDaemon, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok || types.ExprString(ifs.Cond) != "teeRefresher != nil" {
			return true
		}
		ast.Inspect(ifs.Body, func(m ast.Node) bool {
			if c, ok := m.(*ast.CallExpr); ok {
				guarded[types.ExprString(c)] = true
			}
			return true
		})
		return true
	})
	for _, want := range []string{"teeRefresher.Trigger()", "s.SetOnWeightsPublished(teeRefresher.Trigger)"} {
		if !guarded[want] {
			t.Errorf("%s is not inside `if teeRefresher != nil`", want)
		}
	}

	// First position of each call, for the ordering checks below.
	calls := map[string]token.Pos{}
	var modelsReadsCatalog, modelsReturnsCatalog bool
	var auxNodeID string
	ast.Inspect(runDaemon, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if _, seen := calls[types.ExprString(x)]; !seen {
				calls[types.ExprString(x)] = x.Pos()
			}
		case *ast.CompositeLit:
			if types.ExprString(x.Type) != "tee.AuxInputs" {
				return true
			}
			for _, el := range x.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch types.ExprString(kv.Key) {
				case "NodeID":
					auxNodeID = types.ExprString(kv.Value)
				case "Models":
					ast.Inspect(kv.Value, func(m ast.Node) bool {
						switch c := m.(type) {
						case *ast.CallExpr:
							if types.ExprString(c) == "attestedCatalog.Load()" {
								modelsReadsCatalog = true
							}
						case *ast.ReturnStmt:
							if len(c.Results) == 1 && types.ExprString(c.Results[0]) == "srv.AttestedModels(driverCtx)" {
								modelsReturnsCatalog = true
							}
						}
						return true
					})
				}
			}
		}
		return true
	})

	if !modelsReadsCatalog || !modelsReturnsCatalog {
		t.Error("tee.AuxInputs.Models does not return attestedCatalog.Load()'s AttestedModels — the node would attest no models")
	}
	// The operator id is the tempting wrong value: same type, one field over.
	if auxNodeID != "cfg.Zs.NodeID" {
		t.Errorf("tee.AuxInputs.NodeID = %q, want cfg.Zs.NodeID — every verifier would refuse the aux binding", auxNodeID)
	}
	for _, want := range []string{
		"attestedCatalog.Store(s)",
		"teeRefresher.Trigger()",
		"s.SetOnWeightsPublished(teeRefresher.Trigger)",
		"s.ComputeWeightsDigestsAtBoot(driverCtx)",
		"onEphemeralRotate(teeRefresher.Trigger)",
	} {
		if _, ok := calls[want]; !ok {
			t.Errorf("runDaemon no longer calls %s", want)
		}
	}
	// A Trigger before the Store re-mints with no catalog to read. A hook set
	// after the boot pass starts races the pass on an unsynchronized field
	// and can miss its publish.
	for _, order := range [][2]string{
		{"attestedCatalog.Store(s)", "teeRefresher.Trigger()"},
		{"s.SetOnWeightsPublished(teeRefresher.Trigger)", "s.ComputeWeightsDigestsAtBoot(driverCtx)"},
	} {
		before, ok1 := calls[order[0]]
		after, ok2 := calls[order[1]]
		if ok1 && ok2 && before >= after {
			t.Errorf("runDaemon calls %s after %s", order[0], order[1])
		}
	}
}

// Challenged attestations each cost the enclave a quote, and the limiter
// treats a bucket it was never given as unlimited.
func TestBuildRateLimitPolicies_CarriesAttestationNonce(t *testing.T) {
	got := buildRateLimitPolicies(config.RateLimitsConfig{
		AttestationNonce: config.RateLimitBucket{RPS: 1, Burst: 5},
	})
	if p, ok := got["attestation_nonce"]; !ok || p != (ratelimit.Policy{RPS: 1, Burst: 5}) {
		t.Errorf("attestation_nonce policy = %+v (present %v), want 1 rps / burst 5", p, ok)
	}
}

// assertNotModeGated fails if the runTEEStartupCheck call sits inside an
// `if` whose condition mentions a TEE mode — the shape that would skip
// the check for dstack-tdx while leaving every syntactic assertion
// above satisfied.
func assertNotModeGated(t *testing.T, fn *ast.FuncDecl) {
	t.Helper()

	var enclosing []*ast.IfStmt
	var walk func(n ast.Node, stack []*ast.IfStmt) bool
	walk = func(n ast.Node, stack []*ast.IfStmt) bool {
		switch v := n.(type) {
		case *ast.IfStmt:
			if assign, ok := v.Init.(*ast.AssignStmt); ok && len(assign.Rhs) == 1 {
				if call, ok := assign.Rhs[0].(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "runTEEStartupCheck" {
						enclosing = append(enclosing, stack...)
						return false
					}
				}
			}
			stack = append(stack, v)
		}
		for _, child := range childNodes(n) {
			if !walk(child, stack) {
				return false
			}
		}
		return true
	}
	walk(fn, nil)

	for _, ifStmt := range enclosing {
		var mentionsMode bool
		ast.Inspect(ifStmt.Cond, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && strings.Contains(sel.Sel.Name, "Mode") {
				mentionsMode = true
			}
			if id, ok := n.(*ast.Ident); ok && strings.Contains(id.Name, "TEEMode") {
				mentionsMode = true
			}
			return true
		})
		if mentionsMode {
			t.Error("the runTEEStartupCheck call is gated on a TEE mode — dstack-tdx is the " +
				"only mode implementing StartupChecker, so a mode gate is how the check " +
				"stops running for the one platform it exists for")
		}
	}
}

func childNodes(n ast.Node) []ast.Node {
	var out []ast.Node
	ast.Inspect(n, func(c ast.Node) bool {
		if c == n || c == nil {
			return true
		}
		out = append(out, c)
		return false // direct children only
	})
	return out
}

var (
	_ tee.Provider       = (*fakeCheckedProvider)(nil)
	_ tee.StartupChecker = (*fakeCheckedProvider)(nil)
	_ tee.Provider       = (*fakeUncheckedProvider)(nil)
)
