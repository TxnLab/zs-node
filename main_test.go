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
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/tools/gettime"
)

// discardLogger lives in main_image_test.go (same package).

// TestUsageProbeTimeoutIsTheLLMBudget lived here and is deliberately GONE.
//
// It pinned main.go's `usageProbeTimeout` alias to llm.UsageProbeTimeout so the
// daemon and the live test could not drift onto different budgets. The whole
// gate — both budgets and the one retry between them — now lives in
// llm.UsageProbeGate, which main.go and TestLive_Kronk_UsageProbe both call and
// neither parameterises. There is no longer a budget named outside that
// function for the two to disagree about, so the property is structural and the
// alias it guarded is deleted rather than dead.
//
// Removing it is not a loosening: the test could only ever have failed if
// someone replaced a const alias with a literal, and the code that made that
// possible is gone. Recorded rather than silently dropped because a deleted
// test is otherwise indistinguishable from a lost one.

// TestInterruptBoot_CancelsAndThenReleasesTheSignal pins both halves, because
// each fails silently on its own. If the handler never cancels, an operator's
// Ctrl-C during the usage probe's twenty-minute load retry hard-kills a process
// with an open settlement store and a running driver — no deferred cleanup at
// all. If stop() does not release the signal, runDaemon's REAL handler is
// installed later on a different channel while this one still holds a
// disposition, and nothing about the boot looks wrong until a shutdown signal
// arrives at a serving node and does nothing.
//
// It signals this test process, which is safe in exactly this order: Notify is
// installed first (so the default terminate disposition is already replaced),
// and stop() runs only after the signal has been observed.
func TestInterruptBoot_CancelsAndThenReleasesTheSignal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := interruptBoot(cancel, discardLogger())

	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("find self: %v", err)
	}
	if err := self.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal self: %v", err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		stop()
		t.Fatal("interruptBoot did not cancel the boot context on SIGTERM — a signal during the " +
			"startup checks would kill the process outright, skipping every deferred cleanup")
	}
	// The bool is the ONLY way runDaemon learns the boot was aborted: the ZDR
	// coverage check classifies a cancelled fetch as advisory and returns nil,
	// so a false here means the daemon proceeds to bind listeners on a dead
	// driverCtx — serving inference with the settlement driver already stopped.
	if !stop() {
		t.Error("stop() reported aborted=false after a SIGTERM was observed; runDaemon would " +
			"continue past the startup checks on a cancelled driverCtx")
	}

	// After stop the disposition must be back with the process, or the handler
	// runDaemon installs later is shadowed. signal.Stop is what does it; this
	// asserts stop() actually calls it rather than only closing its own channel.
	probe := make(chan os.Signal, 1)
	signal.Notify(probe, syscall.SIGTERM)
	defer signal.Stop(probe)
	if err := self.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("second signal: %v", err)
	}
	select {
	case <-probe:
	case <-time.After(10 * time.Second):
		t.Fatal("a SIGTERM after stop() reached no handler — interruptBoot's stop must release " +
			"the signal so runDaemon's own handler receives it")
	}
}

// TestInterruptBoot_UnsignalledBootReportsNoAbort is the other half: stop() must
// report false on the ordinary boot, or runDaemon refuses to start every time.
// Asserted separately because a `return true` is as green as a `return false`
// against the signalled case alone.
func TestInterruptBoot_UnsignalledBootReportsNoAbort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := interruptBoot(cancel, discardLogger())
	if stop() {
		t.Error("stop() reported aborted=true with no signal sent — the node would refuse to boot")
	}
	if ctx.Err() != nil {
		t.Errorf("boot context was cancelled without a signal: %v", ctx.Err())
	}
}

// usageProbeExemptProviders are the llm.provider values deliberately outside
// the startup usage gate. Today that is vertexai alone — it forces
// include_usage in its own responses translation, so the gate would re-verify a
// guarantee the provider makes by construction (verifyUsageReporting's godoc has
// the full reason). Listing it here rather than in main.go is the point: the
// production table says what IS gated, and this says what was consciously left
// out, so a provider that is in neither fails the test below instead of quietly
// booting ungated.
var usageProbeExemptProviders = map[string]bool{"vertexai": true}

// TestUsageProbeProviders_CoversEveryConfiguredProvider pins that every
// llm.provider the config package accepts has been CLASSIFIED — gated with a
// retry decision, or explicitly exempt.
//
// The failure it exists to catch is an omission, and omissions are invisible: a
// seventh provider added to the config validator simply never reaches the usage
// gate, so the node boots without ever confirming the backend reports token
// usage and settles streaming work on the estimated fallback forever. Nothing
// logs, nothing fails, and the tell is a receipt months later.
//
// The provider list is read out of the config validator's own rejection message,
// because that message is the one place the supported set is written down in
// full and it cannot go stale without an operator seeing it. If that literal is
// reworded this test fails loudly rather than silently checking nothing — which
// is why the parse errors out rather than skipping.
func TestUsageProbeProviders_CoversEveryConfiguredProvider(t *testing.T) {
	const src = "internal/config/config.go"
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	const marker = "is not supported (only "
	i := strings.Index(string(raw), marker)
	if i < 0 {
		t.Fatalf("%s no longer contains %q — the llm.provider rejection message was reworded. "+
			"Update this test to read the new one; do not delete it, the omission it catches is silent.", src, marker)
	}
	rest := string(raw)[i+len(marker):]
	j := strings.Index(rest, ")")
	if j < 0 {
		t.Fatalf("%s: could not find the end of the provider list after %q", src, marker)
	}
	list := strings.NewReplacer(", or ", ",", " or ", ",", ", ", ",").Replace(rest[:j])

	var supported []string
	for _, name := range strings.Split(list, ",") {
		if name = strings.TrimSpace(name); name != "" {
			supported = append(supported, name)
		}
	}
	// A rewording that yields one or two names would make every assertion below
	// vacuously true, so the count is checked before the membership.
	if len(supported) < 3 {
		t.Fatalf("%s: parsed only %v out of the rejection message — the parse is wrong, "+
			"not the code under test", src, supported)
	}
	t.Logf("config accepts %d llm.provider values: %v", len(supported), supported)

	for _, name := range supported {
		if _, gated := usageProbeProviders[name]; gated {
			continue
		}
		if usageProbeExemptProviders[name] {
			continue
		}
		t.Errorf("llm.provider %q is accepted by config but appears in neither usageProbeProviders "+
			"nor usageProbeExemptProviders. A node configured with it boots WITHOUT the startup "+
			"usage-reporting gate and would bill streaming work from the estimated fallback. Add it "+
			"to the table with a loadsWeights answer, or to the exempt list with a reason.", name)
	}
	// The reverse direction: a table entry naming a provider config rejects is
	// dead weight that reads as coverage.
	for name := range usageProbeProviders {
		if !slices.Contains(supported, name) {
			t.Errorf("usageProbeProviders names %q, which %s does not accept as an llm.provider", name, src)
		}
	}
}

// TestUsageProbeProviders_RetryOnlyWhereWeightsLoadHere pins the VALUES, which
// membership alone does not. Flipping openai_passthrough to true left the whole
// module green when only the key check existed, and the cost of that flip is
// concrete: an openai_passthrough node whose upstream load balancer accepts the
// connection and never answers takes ~21 minutes to fail boot instead of 60s,
// logging a WARN that asserts a weight load which cannot be happening on this
// host.
func TestUsageProbeProviders_RetryOnlyWhereWeightsLoadHere(t *testing.T) {
	if usageProbeProviders["openai_passthrough"] {
		t.Error("openai_passthrough must NOT get the load retry: it may front a hosted API and " +
			"nothing here can tell, so a zero-frame deadline means unresponsive, not loading")
	}
	// The four that name a runtime this host runs. Each is the reason the retry
	// exists at all — a large GGUF reaching VRAM off local disk.
	for _, p := range []string{"local", "kronk", "llamacpp", "lmstudio"} {
		if !usageProbeProviders[p] {
			t.Errorf("llm.provider %q loads weights on this host and must get the load retry; "+
				"without it a large model fails boot at 60s while the backend is healthy", p)
		}
	}
}

// TestVerifyUsageReporting_PassesTheTableValueToTheGate pins the WIRING between
// the two tests above and the gate.
//
// The tables can be right and the call site still hardcode `true` — measured,
// that mutation left `go test ./...` green, and it reinstates exactly the
// twenty-minute boot hang the openai_passthrough=false entry exists to prevent.
// This is a source-level assertion because the runtime alternative cannot be
// written: distinguishing loadsWeights true from false through
// verifyUsageReporting requires the first attempt to exhaust the gate's own 60s
// budget rather than the caller's context, and a unit test cannot wait that out.
func TestVerifyUsageReporting_PassesTheTableValueToTheGate(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}

	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		if d, ok := decl.(*ast.FuncDecl); ok && d.Recv == nil && d.Name.Name == "verifyUsageReporting" {
			fn = d
			break
		}
	}
	if fn == nil {
		t.Fatal("main.go declares no verifyUsageReporting — if it was renamed, update this test " +
			"rather than deleting it; the mutation it catches is silent")
	}

	// The argument the gate reads, and the local it must come from.
	var gateArg string
	ast.Inspect(fn, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "UsageProbeGate" {
			return true
		}
		if len(call.Args) < 4 {
			t.Errorf("llm.UsageProbeGate called with %d args; expected loadsWeights in position 4", len(call.Args))
			return false
		}
		id, ok := call.Args[3].(*ast.Ident)
		if !ok {
			t.Errorf("llm.UsageProbeGate's loadsWeights argument is %T, not a variable — a "+
				"literal there bypasses usageProbeProviders entirely", call.Args[3])
			return false
		}
		gateArg = id.Name
		return false
	})
	switch gateArg {
	case "":
		t.Fatal("verifyUsageReporting does not call llm.UsageProbeGate — the gate is the one " +
			"definition of the boot check and main.go must run it, not a copy")
	case "true", "false":
		t.Fatalf("llm.UsageProbeGate's loadsWeights argument is the literal %s; it must be the "+
			"value from usageProbeProviders, or an openai_passthrough node gets (or loses) the "+
			"twenty-minute load retry regardless of the table", gateArg)
	}

	// ...and that local must be read out of the table, not computed some other
	// way that happens to agree today.
	var fromTable bool
	ast.Inspect(fn, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) == 0 {
			return true
		}
		if id, ok := assign.Lhs[0].(*ast.Ident); !ok || id.Name != gateArg {
			return true
		}
		for _, rhs := range assign.Rhs {
			idx, ok := rhs.(*ast.IndexExpr)
			if !ok {
				continue
			}
			if id, ok := idx.X.(*ast.Ident); ok && id.Name == "usageProbeProviders" {
				fromTable = true
			}
		}
		return true
	})
	if !fromTable {
		t.Errorf("%q is passed to llm.UsageProbeGate but is not assigned from usageProbeProviders; "+
			"the table is then decorative and the two lists this collapsed can drift again", gateArg)
	}
}

// TestBuildToolRegistry_GetTimeAlwaysRegistered pins the invariant that
// zs_get_time is registered whenever the built-in tools subsystem is
// enabled, even with every configurable tool explicitly turned off. This
// is why buildToolRegistry no longer short-circuits to nil on an "empty"
// registry: get_time keeps it non-empty.
func TestBuildToolRegistry_GetTimeAlwaysRegistered(t *testing.T) {
	off := false
	cfg := &config.Config{}
	// builtin_tools.enabled is nil → defaults to true. Disable every
	// configurable tool; ImageLLM.Provider is "" so no image tools register.
	cfg.Zs.BuiltinTools.WebSearch.Enabled = &off
	cfg.Zs.BuiltinTools.ImageSearch.Enabled = &off
	cfg.Zs.BuiltinTools.WebRead.Enabled = &off

	reg := buildToolRegistry(cfg, discardLogger())
	if reg == nil {
		t.Fatal("registry is nil with builtin_tools enabled; get_time must keep it non-empty")
	}
	if _, ok := reg.Get(gettime.Type); !ok {
		t.Errorf("zs_get_time not registered")
	}
	if got := reg.Len(); got != 1 {
		t.Errorf("registry len = %d, want 1 (only get_time)", got)
	}
}

// TestTEEEgressWarning pins the condition on the startup WARN, which is the
// entire operator-facing half of "disclosure instead of refusal": validateTEE
// does not gate the egress built-in tools (Config.EgressBuiltinTools has the
// argument), so this notice is all that tells an operator their confidential
// node offers them. Deleting the TEE clause, or the whole block, is a one-line
// edit that leaves every other test in the tree green.
func TestTEEEgressWarning(t *testing.T) {
	off := false
	teeCfg := func() *config.Config {
		cfg := &config.Config{}
		cfg.TEE.Mode = config.TEEModeDstackTDX
		return cfg
	}

	t.Run("fires with tee.mode set and the tools at their defaults", func(t *testing.T) {
		got := teeEgressWarning(teeCfg())
		if !slices.Contains(got, "zs_web_search") || !slices.Contains(got, "zs_web_read") {
			t.Errorf("teeEgressWarning() = %v, want it to name the egress tools", got)
		}
		// zs_get_time reaches nobody, so naming it would make the
		// warning over-broad and train operators to ignore it.
		if slices.Contains(got, "zs_get_time") {
			t.Errorf("teeEgressWarning() = %v, want it NOT to name zs_get_time", got)
		}
	})

	t.Run("silent with no tee.mode", func(t *testing.T) {
		// The tools are on by default on every node; only a
		// confidential node's published posture makes them worth a
		// warning, so an unconditional one would fire fleet-wide.
		if got := teeEgressWarning(&config.Config{}); len(got) != 0 {
			t.Errorf("teeEgressWarning() = %v on a non-TEE node, want none", got)
		}
	})

	t.Run("silent when the operator withheld them", func(t *testing.T) {
		cfg := teeCfg()
		cfg.Zs.BuiltinTools.Enabled = &off
		if got := teeEgressWarning(cfg); len(got) != 0 {
			t.Errorf("teeEgressWarning() = %v with builtin_tools off, want none", got)
		}

		perTool := teeCfg()
		perTool.Zs.BuiltinTools.WebSearch.Enabled = &off
		perTool.Zs.BuiltinTools.ImageSearch.Enabled = &off
		perTool.Zs.BuiltinTools.WebRead.Enabled = &off
		if got := teeEgressWarning(perTool); len(got) != 0 {
			t.Errorf("teeEgressWarning() = %v with every egress tool off, want none", got)
		}
	})
}

// TestBuildToolRegistry_GlobalDisableSkipsGetTime verifies the global
// builtin_tools.enabled:false toggle still turns the whole subsystem off,
// get_time included — that's the operator's "no built-in tools" lever.
func TestBuildToolRegistry_GlobalDisableSkipsGetTime(t *testing.T) {
	off := false
	cfg := &config.Config{}
	cfg.Zs.BuiltinTools.Enabled = &off

	if reg := buildToolRegistry(cfg, discardLogger()); reg != nil {
		t.Errorf("registry should be nil when builtin_tools.enabled=false, got non-nil (len=%d)", reg.Len())
	}
}

// TestRunDaemon_NoOsExit enforces runDaemon's central invariant: it must
// return an exit code, never terminate the process directly. A direct exit
// skips deferred functions, and runDaemon's defers are the only things that
// reap the supervised llama-server child and tear down the background
// workers + settlement DB handle in order. An exit added to a new init step
// would silently make that teardown dead code on that path — exactly the
// regression this test exists to catch, since the failure is invisible at
// runtime (the process exits either way).
//
// Scope, deliberately wider than runDaemon itself: it checks EVERY function
// in main.go except main, because runDaemon's init helpers (buildProvider,
// buildImageProvider, buildEscrowWiring, verifyUsageReporting, ...) are
// where a new failure path would most naturally be added, and an exit there
// skips the caller's defers just the same. main is exempt — its subcommand
// dispatch is the one place a direct exit is correct, since nothing is
// deferred yet.
//
// It also matches log.Fatal*, which is the idiomatic-Go form of this bug
// (it calls os.Exit(1) internally) and needs only an import to appear, and
// syscall.Exit. Import aliases are resolved, so `stdos "os"` is still
// caught. This reads main.go from disk rather than the compiled package —
// good enough, since the file is the thing under review.
func TestRunDaemon_NoOsExit(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}

	// Resolve local names for the packages that can end a process, so an
	// aliased import can't slip past. Key: local name → import path.
	exiters := map[string]string{}
	for _, imp := range file.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if path != "os" && path != "log" && path != "syscall" {
			continue
		}
		name := path
		if imp.Name != nil {
			if imp.Name.Name == "." {
				t.Errorf("main.go dot-imports %q, which defeats this check — use a normal import", path)
				continue
			}
			name = imp.Name.Name
		}
		exiters[name] = path
	}

	// Fatal, not Errorf: if runDaemon is gone the invariant is unpinned, and
	// silently passing is worse than a loud failure.
	var sawRunDaemon bool
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name == "main" {
			continue
		}
		if fn.Recv == nil && fn.Name.Name == "runDaemon" {
			sawRunDaemon = true
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			path, isExiter := exiters[pkg.Name]
			if !isExiter {
				return true
			}
			bad := (path == "os" || path == "syscall") && sel.Sel.Name == "Exit"
			bad = bad || (path == "log" && strings.HasPrefix(sel.Sel.Name, "Fatal"))
			if bad {
				t.Errorf("%s: %s.%s in %s — return an exit code instead; terminating here skips the deferred provider-stop and background teardown",
					fset.Position(call.Pos()), pkg.Name, sel.Sel.Name, fn.Name.Name)
			}
			return true
		})
	}
	if !sawRunDaemon {
		t.Fatal("runDaemon not found in main.go — if it was renamed, retarget this test rather than deleting it")
	}
}
