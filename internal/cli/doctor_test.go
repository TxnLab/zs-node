/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/probe"
)

// doctorFixture writes a config naming the fake backend and returns its path.
// The template carries a full, valid operator identity so every failure a test
// sees is the one it introduced.
type doctorFixture struct {
	backend   string
	model     string
	toolUse   string // "true" | "false" | "" (omit)
	reasonSup string // "true" | "false" | "" (omit)
	efforts   []string
	translate string // "true" | "false" | "" (omit)
	extra     string
	// window overrides the declared context_window (0 = the 4096 default), and
	// maxOut adds a context.max_output_tokens line ("" omits it, which is the
	// state the sizing check reports on).
	window uint64
	maxOut string
}

func writeDoctorConfig(t *testing.T, fx doctorFixture) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, `server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  models:
    %q:
      source: "hf:%s"
      pricing: {input_rate: 0.5, output_rate: 1.5}
      context:
        context_window: %d
`, fx.model, fx.model, cmp.Or(fx.window, 4096))
	if fx.maxOut != "" {
		fmt.Fprintf(&b, "        max_output_tokens: %s\n", fx.maxOut)
	}
	if fx.toolUse != "" {
		fmt.Fprintf(&b, "        tool_use: %s\n", fx.toolUse)
	}
	if fx.reasonSup != "" || len(fx.efforts) > 0 {
		b.WriteString("        reasoning:\n")
		if fx.reasonSup != "" {
			fmt.Fprintf(&b, "          supported: %s\n", fx.reasonSup)
		}
		if len(fx.efforts) > 0 {
			fmt.Fprintf(&b, "          allowed_efforts: [%s]\n", strings.Join(quoteAll(fx.efforts), ", "))
		}
	}
	fmt.Fprintf(&b, `llm:
  provider: openai_passthrough
  openai:
    base_url: %s
`, fx.backend)
	if fx.translate != "" {
		fmt.Fprintf(&b, "    translate_responses_to_chat: %s\n", fx.translate)
	}
	b.WriteString(fx.extra)

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func quoteAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}

// doctorFlagsFor is a fully offline, non-chain run — the config and backend
// sections only, which is what these tests are about.
func doctorFlagsFor(path string) doctorFlags {
	return doctorFlags{
		configPath: path,
		probeMode:  "full",
		noChain:    true,
		offline:    true,
		assumeYes:  true,
		timeout:    doctorTimeout,
	}
}

type doctorRun struct {
	code   int
	err    error
	stdout string
	stderr string
}

func runDoctorT(t *testing.T, f doctorFlags) doctorRun {
	t.Helper()
	var out, errOut bytes.Buffer
	code, err := runDoctor(t.Context(), f, strings.NewReader(""), &out, &errOut)
	return doctorRun{code: code, err: err, stdout: out.String(), stderr: errOut.String()}
}

// text is everything the run printed, whichever stream it chose.
func (r doctorRun) text() string { return r.stdout + r.stderr }

func (r doctorRun) mustContain(t *testing.T, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(r.text(), w) {
			t.Errorf("output does not mention %q\n--- output ---\n%s", w, r.text())
		}
	}
}

// --- the headline case -----------------------------------------------------

// A config that advertises tool use against a backend that rejects tools[]
// serves a 4xx to every tool-using client, and nothing in the node's own logs
// says so. Catching it is the reason this command exists, so it must be a
// failure, not a note.
func TestDoctor_ConfigDeclaresToolUseBackendRejects(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.rejectTools = true
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m", toolUse: "true"})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.err != nil {
		t.Fatalf("doctor errored: %v", run.err)
	}
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — an over-advertised capability is a failure", run.code)
	}
	run.mustContain(t, "context.tool_use", "rejects tools[]")
}

// The inverse of the reported false negative, end to end: a backend that only
// takes tool_choice:"auto" must come out tool-capable, and the exam must say
// so rather than reporting the old wrong tool_use: false.
func TestDoctor_ForcedToolChoiceRejectionIsNotAToolFailure(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.rejectForcedToolChoice = true
	f.toolCallInResponse = true
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m", toolUse: "true"})

	run := runDoctorT(t, doctorFlagsFor(path))
	if strings.Contains(run.text(), "rejects tools[]") {
		t.Errorf("reported a tool rejection for a backend that accepts tools\n%s", run.text())
	}
	run.mustContain(t, "tools accepted", `tool_choice:"required"`)
}

// The other half of the operator's report: a model that reasons but rejects
// the knob. Declaring supported: false silently disables reasoning replay, and
// declaring efforts the backend rejects 400s any client that sets one.
func TestDoctor_ReasoningMismatches(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.emitReasoning = true
	f.rejectReasoning = true
	path := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m",
		reasonSup: "false", efforts: []string{"low", "medium", "high"},
	})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — advertised efforts the backend rejects 400 real clients", run.code)
	}
	run.mustContain(t,
		"context.reasoning.supported", "emits reasoning",
		"context.reasoning.allowed_efforts", "rejects reasoning_effort entirely")
}

// A config that agrees with its backend passes cleanly. Without this, every
// other assertion here could be satisfied by a command that always fails.
func TestDoctor_HealthyConfigExitsZero(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.toolCallInResponse = true
	path := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m", toolUse: "true", translate: "true",
	})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.err != nil {
		t.Fatalf("doctor errored: %v", run.err)
	}
	if run.code != 0 {
		t.Errorf("exit code = %d, want 0\n%s", run.code, run.text())
	}
	run.mustContain(t, "config loads", "backend reachable", "streaming reports usage")
	// The DETAIL, not just the row title — the two fail arms emit the same
	// title, so matching it alone leaves any string free to sit in the detail.
	// This row must state the evidence it actually has (a one-token stream) and
	// must NOT promise the startup gate will pass: the gate sends no max_tokens
	// and runs a full generation on a deadline that this probe never times.
	run.mustContain(t, "1-token stream")
	if strings.Contains(run.text(), "startup usage gate would pass") {
		t.Errorf("the streaming-usage row promises a boot outcome it cannot observe:\n%s", run.text())
	}
}

// TestDoctor_EnforceInputBudgetReportedWithTheRightLabel pins the LABEL, not
// just the branch. The warn arm used to read "zs.reserve.enforce_input_budget
// is on" while firing only when it is OFF, so doctor printed
// "…enforce_input_budget is on — it is OFF." to an operator. Nothing in the
// suite observed this check at all — the whole block could be deleted green —
// which is exactly how a label saying the opposite of the truth survived.
func TestDoctor_EnforceInputBudgetReportedWithTheRightLabel(t *testing.T) {
	newRun := func(t *testing.T) doctorRun {
		t.Helper()
		f := newFakeLLM(t, "org/m", 4096)
		f.toolCallInResponse = true
		path := writeDoctorConfig(t, doctorFixture{
			backend: f.URL(), model: "org/m", toolUse: "true", translate: "true",
		})
		return runDoctorT(t, doctorFlagsFor(path))
	}

	// Assert the rendered SEVERITY GLYPH together with the label, not the label
	// alone. Every severity emits the same label text, so a bare substring match
	// passes whether the row is ok, warn or FAIL — which would let a correctly
	// configured node be warned at, or a node in the documented monitor mode be
	// FAILed (non-zero exit, breaking any operator CI gate on `zs-node doctor`).
	// Assert the WHOLE rendered row — glyph, label AND detail column — with the
	// trailing newline. The original defect was a label contradicting its own
	// state; pinning only the label lets the same contradiction reappear one
	// column right ("is off   (on)"), which is a real regression a first pass
	// of this test missed. Detail also ships in doctor's JSON output, so a
	// machine consumer reads it too.
	t.Run("on", func(t *testing.T) {
		run := newRun(t)
		run.mustContain(t, "ok    zs.reserve.enforce_input_budget is on\n")
		if run.code != 0 {
			t.Errorf("exit code = %d, want 0 with enforcement on\n%s", run.code, run.text())
		}
	})

	t.Run("off", func(t *testing.T) {
		t.Setenv("NODE_ZS_RESERVE_ENFORCE_INPUT_BUDGET", "false")
		run := newRun(t)
		run.mustContain(t,
			"warn  zs.reserve.enforce_input_budget is off   (off)\n",
			// The hint is the other half of the original defect — the row used
			// to read "is on — it is OFF." Pin it too, or it can drift back to
			// contradicting the label.
			"it defaults ON. Callers can then submit more input than they reserved",
		)
		// Case-insensitive so the detail column is covered as well as the label.
		if strings.Contains(strings.ToLower(run.text()), "enforce_input_budget is on") ||
			strings.Contains(run.text(), "(on)") {
			t.Errorf("doctor described the setting as on while it is off:\n%s", run.text())
		}
		// warn, not fail: monitor mode is documented and supported, so it must
		// not break an operator's CI gate.
		if run.code != 0 {
			t.Errorf("exit code = %d, want 0 — monitor mode is supported, not a failure\n%s",
				run.code, run.text())
		}
	})
}

// --- the A/B ---------------------------------------------------------------

// The comparison's whole purpose is to be actionable, so disagreeing with the
// config has to fail rather than merely inform.
func TestDoctor_TranslateFlagDisagreesWithAB(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.toolCallInResponse = true
	f.hasResponses = false // so the translated route is the only one that works
	path := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m", toolUse: "true", translate: "false",
	})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1", run.code)
	}
	run.mustContain(t, "llm.openai.translate_responses_to_chat", "recommends true")
}

func TestDoctor_NoABSkipsTheComparison(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.toolCallInResponse = true
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m", toolUse: "true"})

	fl := doctorFlagsFor(path)
	fl.noAB = true
	run := runDoctorT(t, fl)
	if strings.Contains(run.text(), "responses→chat translation") {
		t.Errorf("--no-ab still ran the comparison\n%s", run.text())
	}
}

// --- config-section checks -------------------------------------------------

// loadConfig installs a placeholder key when the env var is unset. Without an
// explicit test for it, a keyless shell reads as perfectly healthy and then
// every backend call 401s for a reason the checklist never names.
func TestDoctor_MissingAPIKeyIsAFailure(t *testing.T) {
	t.Setenv(defaultAPIKeyEnv, "")
	os.Unsetenv(defaultAPIKeyEnv)
	t.Cleanup(func() { os.Setenv(defaultAPIKeyEnv, "test-upstream-key") })

	f := newFakeLLM(t, "org/m", 4096)
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m"})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — openai_passthrough refuses to start without a key", run.code)
	}
	run.mustContain(t, "upstream API key present", defaultAPIKeyEnv)
	// And the probe must not have sent the placeholder as a bearer token.
	if strings.Contains(run.text(), apiKeyPlaceholder) {
		t.Error("the internal placeholder key leaked into the exam output")
	}
}

// The key belongs in the config file just as legitimately as in the
// environment — config.Load takes either. The doctor must load the way the
// DAEMON does, or it reports a missing key for a config the node runs fine.
//
// This regressed once: the exam borrowed the wizard's loadConfig helper, which
// installs a placeholder into the key env var when it's unset. applyEnv then
// overwrites the YAML value with that placeholder (an env var that is PRESENT
// always wins), so a config carrying a real key came out looking keyless — the
// exam demanded an export, and probed the backend unauthenticated.
func TestDoctor_APIKeyFromConfigFileNeedsNoEnvVar(t *testing.T) {
	os.Unsetenv(defaultAPIKeyEnv)
	t.Cleanup(func() { os.Setenv(defaultAPIKeyEnv, "test-upstream-key") })

	const fileKey = "sk-key-that-lives-in-the-yaml"
	// The probe fans out across models and endpoints, so the handler runs on
	// many goroutines at once — this has to be guarded.
	var mu sync.Mutex
	var sawAuth []string
	f := newFakeLLM(t, "org/m", 4096)
	f.onRequest = func(r *http.Request) {
		h := r.Header.Get("Authorization")
		if h == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		sawAuth = append(sawAuth, h)
	}
	path := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m",
		extra: "    api_key: " + fileKey + "\n",
	})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.err != nil {
		t.Fatalf("doctor errored: %v", run.err)
	}
	if strings.Contains(run.text(), "set llm.openai.api_key in the config, or export") {
		t.Errorf("demanded an env var for a key the config file supplies\n%s", run.text())
	}
	if !strings.Contains(run.text(), "(from llm.openai.api_key)") {
		t.Errorf("did not report the config file as the key's source\n%s", run.text())
	}
	// And the probe must actually USE it — reporting the key while sending
	// requests unauthenticated would be the same bug with better wording.
	mu.Lock()
	defer mu.Unlock()
	if len(sawAuth) == 0 {
		t.Fatal("the backend saw no Authorization header — the probe dropped the config's key")
	}
	for _, h := range sawAuth {
		if h != "Bearer "+fileKey {
			t.Fatalf("probe sent %q, want the config file's key", h)
		}
	}
}

// `init --from` reads a config the operator already runs, so it has the same
// obligation: a key declared in the file is a real key, and re-prompting for it
// (or probing without it) is wrong.
func TestInit_FromReusesTheConfigFileAPIKey(t *testing.T) {
	os.Unsetenv(defaultAPIKeyEnv)
	t.Cleanup(func() { os.Setenv(defaultAPIKeyEnv, "test-upstream-key") })

	const fileKey = "sk-key-that-lives-in-the-yaml"
	var mu sync.Mutex
	var sawAuth []string
	f := newFakeLLM(t, "org/m", 4096)
	f.onRequest = func(r *http.Request) {
		h := r.Header.Get("Authorization")
		if h == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		sawAuth = append(sawAuth, h)
	}
	prior := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m",
		extra: "    api_key: " + fileKey + "\n",
	})

	fl := baseFlags(f.URL())
	fl.from = prior
	var out, errOut bytes.Buffer
	if err := runInit(t.Context(), fl, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("init --from: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sawAuth) == 0 {
		t.Fatal("the backend saw no Authorization header — init dropped the config file's key")
	}
	for _, h := range sawAuth {
		if h != "Bearer "+fileKey {
			t.Fatalf("probe sent %q, want the config file's key", h)
		}
	}
	// And it must still never write the key into the generated file.
	if strings.Contains(out.String(), fileKey) {
		t.Error("the API key was written into the generated config")
	}
}

// The env var wins over the file, and the exam has to say so — that override
// is silent everywhere else.
func TestDoctor_APIKeyEnvOverrideIsNamed(t *testing.T) {
	t.Setenv(defaultAPIKeyEnv, "sk-from-the-environment")
	f := newFakeLLM(t, "org/m", 4096)
	path := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m",
		extra: "    api_key: sk-key-that-lives-in-the-yaml\n",
	})

	run := runDoctorT(t, doctorFlagsFor(path))
	if !strings.Contains(run.text(), "overriding the config") {
		t.Errorf("did not report that the environment overrode the file's key\n%s", run.text())
	}
}

// An exported-but-empty variable clobbers a good YAML key and stops the node
// booting, with nothing pointing at the shell. Name it specifically.
func TestDoctor_EmptyEnvKeyOverridingConfigIsNamed(t *testing.T) {
	t.Setenv(defaultAPIKeyEnv, "")
	f := newFakeLLM(t, "org/m", 4096)
	path := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m",
		extra: "    api_key: sk-key-that-lives-in-the-yaml\n",
	})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — the node would refuse to start", run.code)
	}
	if !strings.Contains(run.text(), "exported but EMPTY") {
		t.Errorf("did not name the empty env var as the cause\n%s", run.text())
	}
}

// A guard on the placeholder fallback rather than a regression test: a config
// broken for a reason that ISN'T the key must still report that reason. The
// fallback exists only to keep the exam running past a missing key, and must
// never turn an unrelated config error into a key complaint.
func TestDoctor_NonKeyLoadFailureReportsTheRealError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	// operator_id 0 is rejected by config.Load; the key is present.
	cfg := `server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 0
  node_id: 1
llm:
  provider: openai_passthrough
  openai:
    base_url: http://127.0.0.1:1/v1
    api_key: sk-present
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	run := runDoctorT(t, doctorFlagsFor(path))
	if run.code != 2 {
		t.Errorf("exit code = %d, want 2", run.code)
	}
	if run.err == nil || strings.Contains(run.err.Error(), "api_key") {
		t.Errorf("error = %v, want the real (operator_id) failure, not a key complaint", run.err)
	}
}

// A model the identity gate drops loads fine and is then silently withheld
// from discovery, so an operator can run for weeks wondering why it is never
// selected.
func TestDoctor_ProvenanceGateDropsModel(t *testing.T) {
	f := newFakeLLM(t, "mystery", 4096)
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := fmt.Sprintf(`server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  models:
    "mystery":
      pricing: {input_rate: 0.5, output_rate: 1.5}
llm:
  provider: openai_passthrough
  openai:
    base_url: %s
`, f.URL())
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1", run.code)
	}
	run.mustContain(t, "provenance gate", "mystery")
}

// The same config-only check on a provider that reports its own source: the
// would-drop set is a superset there, because the runner rescues an unknown
// subset of it at advertise time. Failing the exam on it would send an operator
// hunting a problem the node doesn't have, so it degrades to a warning — while
// still naming the models, since the runner may name none of them if its native
// endpoints need an admin token.
func TestDoctor_ProvenanceGateWarnsOnlyForRunnerSourcedProvider(t *testing.T) {
	f := newFakeLLM(t, "mystery", 4096)
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := fmt.Sprintf(`server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  models:
    "mystery":
      pricing: {input_rate: 0.5, output_rate: 1.5}
llm:
  provider: kronk
  openai:
    base_url: %s
`, f.URL())
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	run := runDoctorT(t, doctorFlagsFor(path))
	run.mustContain(t, "provenance gate", "mystery")
	if strings.Contains(run.text(), "clients never select them") {
		t.Error("the gate check still asserts the drop outright for a runner-sourced provider")
	}
	if !strings.Contains(run.text(), "reports a source per model") {
		t.Errorf("the gate check does not explain what fills the gap:\n%s", run.text())
	}
}

// kronkDoctorConfig writes a config for a Kronk backend whose models declare no
// source of their own — the shape whose whole provenance answer comes from the
// runner.
func kronkDoctorConfig(t *testing.T, provider, baseURL string, models ...string) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprint(&b, `server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  models:
`)
	for _, id := range models {
		fmt.Fprintf(&b, "    %q:\n      pricing: {input_rate: 0.5, output_rate: 1.5}\n", id)
	}
	fmt.Fprintf(&b, "llm:\n  provider: %s\n  openai:\n    base_url: %s\n    api_key: k\n", provider, baseURL)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Naming the wrong provider for a Kronk is not a metadata loss, it is a total
// outage of the catalog: its ids never name the repo it serves, and only the
// kronk provider reads the source that makes them pass the identity gate. The exam has
// both facts in hand — the fingerprint and the configured provider — so it must
// say so, and as a failure.
func TestDoctor_KronkBackendUnderPassthroughIsAFailure(t *testing.T) {
	f := newFakeLLM(t, "Qwen3-8B-Q8_0", 32768)
	f.kronkLayout = map[string]string{"Qwen3-8B-Q8_0": "unsloth/Qwen3-8B-GGUF"}
	path := kronkDoctorConfig(t, "openai_passthrough", f.URL(), "Qwen3-8B-Q8_0")

	run := runDoctorT(t, doctorFlagsFor(path))
	run.mustContain(t, "llm.provider matches the backend", "llm.provider: \"kronk\"")
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — a Kronk under openai_passthrough advertises nothing", run.code)
	}
}

// The same check on a backend whose provider only costs metadata stays a
// warning. Failing the exam over it would train operators to ignore the row.
func TestDoctor_ProviderMismatchWithoutIdentityLossIsAWarning(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096) // fingerprints vLLM → openai_passthrough
	path := kronkDoctorConfig(t, "kronk", f.URL(), "org/m")

	run := runDoctorT(t, doctorFlagsFor(path))
	run.mustContain(t, "llm.provider matches the backend")
	if strings.Contains(run.text(), "serves nothing on /v1/models") {
		t.Error("a provider mismatch that costs only metadata was reported as an identity-gate outage")
	}
}

// The config section can only qualify the gate verdict on a runner-sourced
// provider, because it is offline by contract. The backend section is not — it
// already read the live per-model source in this same run, so it must resolve
// what the config section hedged rather than leave the operator to go and look.
func TestDoctor_KronkBackendResolvesTheGateVerdict(t *testing.T) {
	f := newFakeLLM(t, "Qwen3-8B-Q8_0", 32768)
	f.extraModels = []string{"orphan-Q8_0"}
	f.kronkLayout = map[string]string{
		"Qwen3-8B-Q8_0": "unsloth/Qwen3-8B-GGUF",
		"orphan-Q8_0":   "", // dropped in the models root — Kronk names no repo
	}
	path := kronkDoctorConfig(t, "kronk", f.URL(), "Qwen3-8B-Q8_0", "orphan-Q8_0")

	run := runDoctorT(t, doctorFlagsFor(path))
	// Exactly the one the backend can't name. The config section still lists
	// both, correctly — it is offline and can only report the superset.
	run.mustContain(t, "backend supplies the missing model sources", "1 unsourced: orphan-Q8_0")
	if strings.Contains(run.text(), "2 unsourced") {
		t.Errorf("the model the backend does source was reported as dropped:\n%s", run.text())
	}
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — orphan-Q8_0 really is withheld", run.code)
	}
}

// And when the backend sources all of them, the hedge clears completely.
func TestDoctor_KronkBackendSourcesEveryModel(t *testing.T) {
	f := newFakeLLM(t, "Qwen3-8B-Q8_0", 32768)
	f.kronkLayout = map[string]string{"Qwen3-8B-Q8_0": "unsloth/Qwen3-8B-GGUF"}
	path := kronkDoctorConfig(t, "kronk", f.URL(), "Qwen3-8B-Q8_0")

	run := runDoctorT(t, doctorFlagsFor(path))
	run.mustContain(t, "backend supplies the missing model sources", "hf:unsloth/Qwen3-8B-GGUF")
	if strings.Contains(run.text(), "unsourced") {
		t.Errorf("a fully-sourced Kronk still reported a dropped model:\n%s", run.text())
	}
}

// capacityDoctorConfig writes a Kronk config with an explicit global cap and,
// per model, an optional override (0 = inherit). Deliberately no `context:`
// block on any model: max_active_tickets is a sibling of it, so this doubles as
// the guard that the check isn't hidden behind a has-context branch.
func capacityDoctorConfig(t *testing.T, baseURL string, global int, caps map[string]int) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, `server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  max_active_tickets: %d
  models:
`, global)
	for _, id := range slices.Sorted(maps.Keys(caps)) {
		fmt.Fprintf(&b, "    %q:\n      pricing: {input_rate: 0.5, output_rate: 1.5}\n", id)
		if caps[id] > 0 {
			fmt.Fprintf(&b, "      max_active_tickets: %d\n", caps[id])
		}
	}
	fmt.Fprintf(&b, "llm:\n  provider: kronk\n  openai:\n    base_url: %s\n    api_key: k\n", baseURL)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func kronkCapacityBackend(t *testing.T, admission uint64) *fakeLLM {
	t.Helper()
	f := newFakeLLM(t, "Qwen3-8B-Q8_0", 32768)
	f.kronkLayout = map[string]string{"Qwen3-8B-Q8_0": "unsloth/Qwen3-8B-GGUF"}
	f.kronkAdmission = admission
	// Without the route, and with these configs not translating, the node
	// would refuse to start, and every capacity verdict would sit beside
	// that failure.
	f.hasResponses = true
	return f
}

// Admitting more tickets than the backend will take is a failure, not a
// warning: the node opens the payer's escrow and only then does Kronk refuse,
// so the excess stalls or is rejected upstream on a request the caller could
// not have avoided. They are refunded in full — money is not the bar here, the
// same as every other over-declaration in this table — but the request is lost.
func TestDoctor_ConfigAdmitsMoreThanKronkWill(t *testing.T) {
	f := kronkCapacityBackend(t, 8)
	path := capacityDoctorConfig(t, f.URL(), 16, map[string]int{"Qwen3-8B-Q8_0": 0})

	run := runDoctorT(t, doctorFlagsFor(path))
	run.mustContain(t, "max_active_tickets", "admits 8", "inherited from zs.max_active_tickets")
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — reserves above the backend's capacity are paid-for refusals", run.code)
	}
	// An inherited value is wrong on the GLOBAL, and the global is also what
	// every model the operator didn't list runs on. Naming only the per-model
	// key would walk a uniform pool into N overrides with the same wrong number
	// still underneath them — the shape the wizard's collapse exists to avoid.
	run.mustContain(t, "Set zs.max_active_tickets: 8")
}

// A cap the operator wrote by hand is a different fix from one they inherited:
// the per-model key is where their number lives, so that is the key to name.
func TestDoctor_OverAdmittingHintNamesTheDeclaredKey(t *testing.T) {
	f := kronkCapacityBackend(t, 8)
	path := capacityDoctorConfig(t, f.URL(), 8, map[string]int{"Qwen3-8B-Q8_0": 32})

	run := runDoctorT(t, doctorFlagsFor(path))
	run.mustContain(t, `Set zs.models["Qwen3-8B-Q8_0"].max_active_tickets: 8`)
	if strings.Contains(run.text(), "Set zs.max_active_tickets") {
		t.Errorf("pointed at the global for a cap the operator declared per model:\n%s", run.text())
	}
}

// The mirror image only withholds throughput, so it must not fail the exam —
// an operator may have capped low on purpose.
func TestDoctor_ConfigAdmitsFewerThanKronkWill(t *testing.T) {
	f := kronkCapacityBackend(t, 8)
	path := capacityDoctorConfig(t, f.URL(), 16, map[string]int{"Qwen3-8B-Q8_0": 4})

	run := runDoctorT(t, doctorFlagsFor(path))
	run.mustContain(t, "max_active_tickets", "admits 8", "routes to another operator")
	if run.code != 0 {
		t.Errorf("exit code = %d, want 0 — capping below the backend is a choice, not a defect:\n%s", run.code, run.text())
	}

	strictFlags := doctorFlagsFor(path)
	strictFlags.strict = true
	if strict := runDoctorT(t, strictFlags); strict.code != 1 {
		t.Errorf("--strict exit code = %d, want 1", strict.code)
	}
}

// A cap that already matches has nothing to report, and neither does a backend
// that published no concurrency at all — no evidence, no verdict.
func TestDoctor_CapacityWithNothingToSayIsSilent(t *testing.T) {
	tests := []struct {
		name      string
		admission uint64
		cap       int
	}{
		{"matching cap", 8, 8},
		{"no signal from the backend", 0, 16},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := kronkCapacityBackend(t, tc.admission)
			path := capacityDoctorConfig(t, f.URL(), 16, map[string]int{"Qwen3-8B-Q8_0": tc.cap})

			run := runDoctorT(t, doctorFlagsFor(path))
			if strings.Contains(run.text(), "max_active_tickets") {
				t.Errorf("reported a capacity mismatch where there is none:\n%s", run.text())
			}
		})
	}
}

// max_active_tickets is a top-level ModelConfig key, so the check must run for
// a model carrying no `context:` block — the shape the wizard writes when every
// capability came back unknown. Putting the call below compareConfigToBackend's
// has-context guard would silently skip exactly those configs.
func TestDoctor_CapacityCheckedWithoutAContextBlock(t *testing.T) {
	f := kronkCapacityBackend(t, 8)
	path := capacityDoctorConfig(t, f.URL(), 16, map[string]int{"Qwen3-8B-Q8_0": 0})

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, hasCtx := cfg.Zs.ModelContextFor("Qwen3-8B-Q8_0"); hasCtx {
		t.Fatal("fixture grew a context: block — it no longer guards the call-site placement")
	}
	runDoctorT(t, doctorFlagsFor(path)).mustContain(t, "max_active_tickets", "admits 8")
}

// llama.cpp reports one server-wide slot count rather than a per-model figure,
// and the probe has collected it all along without anything reading it. Warn in
// both directions: llama-server queues past --parallel instead of refusing, so
// neither direction costs a client a rejection.
func TestDoctor_LlamaCppSlotCountMismatchIsAWarning(t *testing.T) {
	for _, global := range []int{16, 2} {
		t.Run(fmt.Sprintf("global-%d", global), func(t *testing.T) {
			f := newFakeLLM(t, "org/m", 4096)
			f.totalSlots = 4
			path := capacityDoctorConfigFor(t, "llamacpp", f.URL(), global, "org/m")

			run := runDoctorT(t, doctorFlagsFor(path))
			run.mustContain(t, "zs.max_active_tickets", "reports 4 slots")
			if run.code != 0 {
				t.Errorf("exit code = %d, want 0 — llama-server queues rather than refusing:\n%s", run.code, run.text())
			}
		})
	}
}

// capacityDoctorConfigFor is capacityDoctorConfig with a caller-chosen provider
// and no per-model overrides, for the whole-backend slot-count check.
func capacityDoctorConfigFor(t *testing.T, provider, baseURL string, global int, model string) string {
	t.Helper()
	body := fmt.Sprintf(`server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  max_active_tickets: %d
  models:
    %q:
      pricing: {input_rate: 0.5, output_rate: 1.5}
llm:
  provider: %s
  openai:
    base_url: %s
    api_key: k
`, global, model, provider, baseURL)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The startup usage gate is a hard boot failure whose message says nothing
// useful. Predicting it is one of the exam's most valuable checks.
func TestDoctor_StreamUsageMissingPredictsBootFailure(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.streamOmitsUsage = true
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m"})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — this backend cannot be served", run.code)
	}
	run.mustContain(t, "streaming reports usage", "REFUSES TO START")
}

// A config section that only runs when the backend is up would be useless
// exactly when an operator most needs it.
func TestDoctor_UnreachableBackendStillRunsConfigSection(t *testing.T) {
	path := writeDoctorConfig(t, doctorFixture{
		backend: "http://127.0.0.1:1/v1", model: "org/m", toolUse: "true",
	})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1", run.code)
	}
	run.mustContain(t, "Config", "config loads", "backend reachable")
}

// --- flags, streams and exit codes -----------------------------------------

func TestDoctor_BadConfigExitsTwo(t *testing.T) {
	run := runDoctorT(t, doctorFlagsFor(filepath.Join(t.TempDir(), "nope.yaml")))
	if run.code != 2 {
		t.Errorf("exit code = %d, want 2 for a config that won't load", run.code)
	}
	if run.err == nil {
		t.Error("expected an error explaining the load failure")
	}
}

func TestDoctor_BadProbeModeExitsTwo(t *testing.T) {
	f := doctorFlagsFor("x.yaml")
	f.probeMode = "sideways"
	if run := runDoctorT(t, f); run.code != 2 {
		t.Errorf("exit code = %d, want 2", run.code)
	}
}

// Two machine formats cannot share stdout; silently interleaving JSONL into a
// JSON document would produce a file that parses as neither.
func TestDoctor_TraceAndJSONBothOnStdoutIsUsageError(t *testing.T) {
	fl := doctorFlagsFor("x.yaml")
	fl.trace, fl.jsonOut = "-", true
	run := runDoctorT(t, fl)
	if run.code != 2 {
		t.Errorf("exit code = %d, want 2", run.code)
	}
	if run.err == nil || !strings.Contains(run.err.Error(), "stdout") {
		t.Errorf("error = %v, want one naming the stdout conflict", run.err)
	}
}

// --trace=- hands stdout to the JSONL, so the human checks must move to stderr
// or a redirect captures a corrupted file.
func TestDoctor_TraceToStdoutMovesChecksToStderr(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m"})
	fl := doctorFlagsFor(path)
	fl.trace = "-"

	run := runDoctorT(t, fl)
	if !strings.Contains(run.stderr, "config loads") {
		t.Errorf("checks did not go to stderr\n--- stderr ---\n%s", run.stderr)
	}
	if strings.Contains(run.stdout, "config loads") {
		t.Errorf("checks leaked onto stdout, corrupting the JSONL\n--- stdout ---\n%s", run.stdout)
	}
	for i, line := range strings.Split(strings.TrimSpace(run.stdout), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("stdout line %d is not JSON: %v\n%s", i, err, line)
		}
	}
}

// --trace writes real evidence to a real file, at 0600, with the key redacted.
func TestDoctor_TraceFileIsRedactedAndPrivate(t *testing.T) {
	const secret = "sk-doctor-secret-9876543210"
	t.Setenv(defaultAPIKeyEnv, secret)

	f := newFakeLLM(t, "org/m", 4096)
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m"})
	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	fl := doctorFlagsFor(path)
	fl.trace = tracePath

	runDoctorT(t, fl)

	raw, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("trace file is empty")
	}
	if bytes.Contains(raw, []byte(secret)) {
		t.Error("the API key leaked into the trace file")
	}
	if !bytes.Contains(raw, []byte(`"step"`)) {
		t.Error("trace records carry no step label")
	}
	info, err := os.Stat(tracePath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("trace file mode = %v, want 0600", perm)
	}
}

func TestDoctor_JSONOutputParses(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.rejectTools = true
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m", toolUse: "true"})
	fl := doctorFlagsFor(path)
	fl.jsonOut = true

	run := runDoctorT(t, fl)
	var got struct {
		ConfigPath string `json:"config_path"`
		Sections   []struct {
			Name   string `json:"name"`
			Checks []struct {
				Label  string `json:"label"`
				Status string `json:"status"`
			} `json:"checks"`
		} `json:"sections"`
		Mismatches []struct {
			Field  string `json:"field"`
			Status string `json:"status"`
		} `json:"mismatches"`
		Report   map[string]any `json:"report"`
		ExitCode int            `json:"exit_code"`
	}
	if err := json.Unmarshal([]byte(run.stdout), &got); err != nil {
		t.Fatalf("stdout is not a JSON document: %v\n%s", err, run.stdout)
	}
	if got.ExitCode != run.code {
		t.Errorf("exit_code in JSON = %d, but the process returned %d", got.ExitCode, run.code)
	}
	if len(got.Sections) == 0 {
		t.Error("no sections in the JSON output")
	}
	if got.Report == nil {
		t.Error("the raw interrogation report is missing — --json supersedes init --report")
	}
	found := false
	for _, m := range got.Mismatches {
		if m.Field == "context.tool_use" && m.Status == "fail" {
			found = true
		}
	}
	if !found {
		t.Errorf("no context.tool_use mismatch in the JSON: %+v", got.Mismatches)
	}
	if strings.Contains(run.stderr, "{") && strings.Contains(run.stderr, "config_path") {
		t.Error("JSON leaked onto stderr as well as stdout")
	}

	// The `model` key is the whole reason check.Model exists — the text
	// renderer's grouping is thoroughly pinned, but the machine-readable twin
	// it was added to serve is the one a script reads. Decoded loosely so the
	// KEY NAME and its PRESENCE are both under test: a struct tag typo, or
	// losing `omitempty`, is invisible to a typed decode.
	var loose struct {
		Sections []struct {
			Name   string           `json:"name"`
			Checks []map[string]any `json:"checks"`
		} `json:"sections"`
	}
	if err := json.Unmarshal([]byte(run.stdout), &loose); err != nil {
		t.Fatalf("stdout is not a JSON document: %v", err)
	}
	modelRows := 0
	for _, sec := range loose.Sections {
		for _, row := range sec.Checks {
			v, present := row["model"]
			if sec.Name != secModels {
				// omitempty: a deployment-level row must not carry an empty
				// `model`, or a consumer grouping on presence sees a phantom.
				if present {
					t.Errorf("%s row %v carries a model key, want it omitted", sec.Name, row["label"])
				}
				continue
			}
			if !present || v == "" {
				t.Errorf("Models row %v carries no model — a --json consumer is back to stripping "+
					"leading spaces and trusting array order", row["label"])
				continue
			}
			if v != "org/m" {
				t.Errorf("Models row %v attributed to %v, want %q", row["label"], v, "org/m")
			}
			modelRows++
		}
	}
	if modelRows == 0 {
		t.Error("no Models rows in the JSON, so the assertions above inspected nothing")
	}
}

// --strict is what makes the exam usable as a CI gate.
func TestDoctor_StrictPromotesWarnings(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.rejectForcedToolChoice = true
	f.toolCallInResponse = true
	path := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m", toolUse: "true", translate: "true",
	})

	fl := doctorFlagsFor(path)
	if run := runDoctorT(t, fl); run.code != 0 {
		t.Fatalf("exit code = %d, want 0 — a forced-tool-choice rejection is a warning\n%s", run.code, run.text())
	}
	fl.strict = true
	if run := runDoctorT(t, fl); run.code != 1 {
		t.Errorf("exit code = %d under --strict, want 1", run.code)
	}
}

// A relay serves no inference, so probing a backend for it would be nonsense —
// but the config and chain sections still apply.
func TestDoctor_RelayOnlySkipsBackend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := `server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  relay_only: true
  escrow_app_id: 1234
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	run := runDoctorT(t, doctorFlagsFor(path))
	run.mustContain(t, "relay_only", "config loads")
	if strings.Contains(run.text(), "backend reachable") {
		t.Errorf("probed a backend for a relay-only node\n%s", run.text())
	}
}

// The probe sends unsealed requests, which a Tinfoil gateway node never sends,
// so its verdicts would describe another node.
func TestBackendTarget_SkipsATinfoilGateway(t *testing.T) {
	cfg := &config.Config{}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://inference-gateway.tinfoil.sh/v1"
	cfg.TEE.UpstreamAttestation.Protocol = config.TEEUpstreamProtocolTinfoilGatewayV1
	if base, skip := backendTarget(cfg, doctorFlags{}); base != "" || !strings.Contains(skip, "gateway") {
		t.Fatalf("backendTarget = %q, %q; want a skip naming the gateway", base, skip)
	}
	cfg.TEE.UpstreamAttestation.Protocol = config.TEEUpstreamProtocolTinfoilV3
	if base, skip := backendTarget(cfg, doctorFlags{}); base == "" || skip != "" {
		t.Fatalf("a router node was skipped: %q", skip)
	}
}

// --base-url is how an operator checks an upgraded backend before touching
// their config.
func TestDoctor_BaseURLOverridesConfig(t *testing.T) {
	stale := newFakeLLM(t, "org/m", 4096)
	fresh := newFakeLLM(t, "org/m", 4096)
	fresh.toolCallInResponse = true
	path := writeDoctorConfig(t, doctorFixture{backend: stale.URL(), model: "org/m", toolUse: "true"})

	fl := doctorFlagsFor(path)
	fl.baseURL = fresh.URL()
	run := runDoctorT(t, fl)
	if !strings.Contains(run.text(), "backend reachable") {
		t.Errorf("did not probe the override URL\n%s", run.text())
	}
}

// Passive mode must never send an inference request, so an operator can run
// the exam against a metered backend for free.
func TestDoctor_PassiveModeSendsNoInference(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m", toolUse: "true"})

	fl := doctorFlagsFor(path)
	fl.probeMode = "passive"
	run := runDoctorT(t, fl)
	if strings.Contains(run.text(), "tools accepted") {
		t.Errorf("passive mode reported an actively-probed capability\n%s", run.text())
	}
	// And it must not invent mismatches from capabilities it never tested.
	if strings.Contains(run.text(), "rejects tools[]") {
		t.Errorf("passive mode produced a capability mismatch it could not have established\n%s", run.text())
	}
}

// Probe findings are the long tail, not an echo. A finding whose subject a
// curated check already renders must not appear twice — the duplicate landed in
// a different section at a different severity ("ok  no native /v1/responses"
// beside "ok  false  native /v1/responses"), which reads as the tool
// disagreeing with itself.
func TestReportProbeFindings_SkipsWhatCuratedChecksAlreadyRender(t *testing.T) {
	covered := []string{
		"no native /v1/responses",
		"/v1/responses probe was inconclusive",
		"tool calls accepted but not emitted",
		"tool calls are emitted as text, not parsed",
		"backend rejected tool calling",
		`tools accepted only with tool_choice: "auto"`,
		`tool_choice: "required" is accepted but not honored`,
		"base_url corrected to https://x/v1",
	}
	for _, s := range covered {
		if !findingHasOwnRow(s) {
			t.Errorf("findingHasOwnRow(%q) = false — this is rendered twice", s)
		}
	}

	// The long tail has no other home and must still surface. The inline
	// chain-of-thought warning in particular is the reason this exists.
	tail := []string{
		"chain-of-thought is emitted inline in the content channel",
		"reasoning_effort accepted but no reasoning content returned",
		"emits reasoning but rejects the reasoning_effort knob",
		"image input left undecided (no config change needed)",
		"active probing limited to 3 of 20 models",
	}
	for _, s := range tail {
		if findingHasOwnRow(s) {
			t.Errorf("findingHasOwnRow(%q) = true — this would be silently dropped", s)
		}
	}
}

// The emission row asserts a CAUSE, so every branch of it has to be earned by
// something the probe actually observed. The row this replaced warned about a
// mismatched --tool-call-parser whenever the auto leg came back without a call —
// which is one synthetic request against one echo tool, and reads as a broken
// deployment to an operator whose real tools fire correctly.
//
// The three states the probe distinguishes must therefore stay distinguished
// here: markup in the content channel is the defect, a forced call disproves it,
// and a model simply declining is neither.
func TestReportToolCallsEmitted_SeparatesDeclinedFromUnparsed(t *testing.T) {
	base := func() probe.Model {
		return probe.Model{ID: "m", ToolsAccepted: truePtr(), ToolCallsEmitted: falsePtr()}
	}
	tests := []struct {
		name    string
		model   func() probe.Model
		want    status
		wantIn  []string
		wantOut []string
	}{
		{
			name: "markup leaked is the conclusive parser defect",
			model: func() probe.Model {
				m := base()
				m.ToolCallMarkupLeak = truePtr()
				return m
			},
			want:   statusWarn,
			wantIn: []string{"raw markup", "--tool-call-parser"},
		},
		{
			name: "a forced call disproves the parser theory",
			model: func() probe.Model {
				m := base()
				m.ForcedToolChoiceAccepted, m.ForcedToolChoice = truePtr(), truePtr()
				return m
			},
			want:    statusOK,
			wantIn:  []string{`tool_choice:"required" forced one`},
			wantOut: []string{"--tool-call-parser", "never fire"},
		},
		{
			name: "accepted-and-ignored forcing keeps the warning, hedged",
			model: func() probe.Model {
				m := base()
				m.ForcedToolChoiceAccepted, m.ForcedToolChoice = truePtr(), falsePtr()
				return m
			},
			want:   statusWarn,
			wantIn: []string{"not conclusive", "--tool-call-parser"},
		},
		{
			// The reported case: nothing but one auto leg that came back in prose.
			name:    "a bare decline is not a verdict",
			model:   base,
			want:    statusOK,
			wantOut: []string{"--tool-call-parser", "never fire"},
		},
		{
			// A rejected "required" says the backend won't take the field — its
			// own row reports that. It is not evidence about parsing, so it must
			// not be read as the second half of a two-probe failure.
			name: "a rejected forcing is not counter-evidence",
			model: func() probe.Model {
				m := base()
				m.ForcedToolChoiceAccepted, m.ForcedToolChoice = falsePtr(), falsePtr()
				return m
			},
			want:    statusOK,
			wantOut: []string{"--tool-call-parser"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var rep doctorReport
			m := tc.model()
			reportToolCallsEmitted(rep.forModel(secModels, m.ID), &m, probe.RuntimeVLLM)

			checks := rep.at(secModels).Checks
			if len(checks) != 1 {
				t.Fatalf("checks = %+v, want exactly one emission row", checks)
			}
			got := checks[0]
			if got.Status != tc.want {
				t.Errorf("status = %v, want %v", got.Status, tc.want)
			}
			text := got.Detail + " " + got.Hint
			for _, want := range tc.wantIn {
				if !strings.Contains(text, want) {
					t.Errorf("row %q does not mention %q", text, want)
				}
			}
			for _, unwanted := range tc.wantOut {
				if strings.Contains(text, unwanted) {
					t.Errorf("row %q asserts %q, which nothing here established", text, unwanted)
				}
			}
		})
	}
}

// Truncation already had a no-verdict rule in the probe; the row must honor it
// rather than rendering the absence as a decline.
func TestReportToolCallsEmitted_SilentWithoutAVerdict(t *testing.T) {
	for _, m := range []probe.Model{
		{ID: "m", ToolsAccepted: truePtr()},  // hit the token cap: no emission verdict
		{ID: "m", ToolsAccepted: falsePtr()}, // rejected outright: the acceptance row owns it
		{ID: "m", ToolsAccepted: falsePtr(), ToolCallsEmitted: falsePtr()},
	} {
		var rep doctorReport
		reportToolCallsEmitted(rep.forModel(secModels, m.ID), &m, probe.RuntimeVLLM)
		if got := rep.at(secModels).Checks; len(got) != 0 {
			t.Errorf("ToolsAccepted=%v ToolCallsEmitted=%v emitted %+v, want no row",
				m.ToolsAccepted, m.ToolCallsEmitted, got)
		}
	}
}

// The runtime-specific hint exists so an LM Studio or Kronk operator isn't sent
// to check vLLM flags. The row that motivated this fix hardcoded vLLM's.
func TestReportToolCallsEmitted_HintFollowsTheRuntime(t *testing.T) {
	m := probe.Model{ID: "m", ToolsAccepted: truePtr(), ToolCallsEmitted: falsePtr(), ToolCallMarkupLeak: truePtr()}

	var rep doctorReport
	reportToolCallsEmitted(rep.forModel(secModels, m.ID), &m, probe.RuntimeKronk)
	hint := rep.at(secModels).Checks[0].Hint
	if !strings.Contains(hint, "Kronk") {
		t.Errorf("hint = %q, want Kronk's own guidance", hint)
	}
	if strings.Contains(hint, "--tool-call-parser") {
		t.Errorf("hint = %q — vLLM advice on a Kronk backend", hint)
	}
}

// A tool probe that got no trustworthy answer must not vanish. It leaves
// ToolsAccepted nil — correctly, an untrustworthy response is not a verdict —
// but nil also means "never probed", so the model rendered with NO tool rows and
// the operator had to notice an absence. Meanwhile the Responses A/B skipped
// itself downstream for want of a tool-capable model, with no visible cause.
func TestDoctor_UndeterminedToolProbeIsVisible(t *testing.T) {
	m := probe.Model{
		ID:                  "m",
		ReasoningEmitted:    truePtr(),
		ToolUseUndetermined: "HTTP 500",
	}

	var rep doctorReport
	checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})

	var row check
	for _, c := range rep.at(secModels).Checks {
		if strings.HasSuffix(c.Label, "tools accepted") {
			row = c
		}
	}
	if row.Label == "" {
		t.Fatalf("no 'tools accepted' row — an undetermined probe is invisible again\n%+v", rep.at(secModels).Checks)
	}
	if row.Status != statusWarn {
		t.Errorf("status = %v, want warn — the A/B is skipped as a result", row.Status)
	}
	if !strings.Contains(row.Detail, "HTTP 500") {
		t.Errorf("detail = %q, want the status the probe actually got", row.Detail)
	}
	if !strings.Contains(row.Hint, "UNKNOWN, not absent") {
		t.Errorf("hint = %q, want it to distinguish no-verdict from unsupported", row.Hint)
	}
}

// The emission verdict is also withheld when the probe truncated before the
// model could call. Correct — but it left no row, so a tool-capable model looked
// unprobed, and the Responses A/B silently dropped to tool_choice:"auto".
func TestDoctor_TruncatedToolProbeIsVisible(t *testing.T) {
	m := probe.Model{
		ID:                    "m",
		ToolsAccepted:         truePtr(),
		ToolCallsUndetermined: "the response hit the 1024-token probe cap before any tool call",
	}

	var rep doctorReport
	checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})

	var row check
	for _, c := range rep.at(secModels).Checks {
		if strings.HasSuffix(c.Label, "tool calls emitted") {
			row = c
		}
	}
	if row.Label == "" {
		t.Fatalf("no emission row for a truncated probe\n%+v", rep.at(secModels).Checks)
	}
	if row.Status != statusOK {
		t.Errorf("status = %v, want ok — nothing was observed to be wrong", row.Status)
	}
	if !strings.Contains(row.Detail, "no verdict") {
		t.Errorf("detail = %q, want it to say no verdict was reached", row.Detail)
	}
	if strings.Contains(row.Detail, "never fire") || strings.Contains(row.Hint, "--tool-call-parser") {
		t.Errorf("row blames the parser for a response that ran out of tokens: %q / %q", row.Detail, row.Hint)
	}
}

// A model whose plain completion never landed reaches this table with nothing
// to say, and every row below is guarded on evidence it therefore doesn't have —
// so it used to render exactly like a model no probe had touched. When it was
// the only target the table said as much out loud: "no chat models were probed",
// for a run that probed it and found a wedged backend.
//
// Both shapes run, and the detail must tell them apart: a status came from
// something that read the request, a dropped connection did not, and the
// operator's next step differs.
func TestDoctor_ChatProbeGapIsNotSilence(t *testing.T) {
	cases := []struct {
		name       string
		set        func(*probe.Model)
		want       string
		wantPrefix string
	}{
		{"no answer", func(m *probe.Model) {
			m.ChatProbeNoAnswer = `Post "http://127.0.0.1:8000/v1/chat/completions": EOF`
		}, "EOF", "(no answer: "},
		{"server error", func(m *probe.Model) { m.ChatProbeFailed = "HTTP 500" }, "HTTP 500", "(failed: "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Carry the metadata a real wedged model carries. Discovery reads the
			// context window off /v1/models — an endpoint that keeps answering
			// while inference is wedged — so a bare zero-valued model cannot show
			// whether the sizing rows were suppressed, and `len(checks) != 1`
			// would pass for a reason unrelated to the code under test.
			m := probe.Model{
				ID: "m", ContextWindow: 4096, MaxOutputTokens: 2048,
				Origins: map[string]probe.Origin{
					"context_window":    probe.OriginRunner,
					"max_output_tokens": probe.OriginRunner,
				},
			}
			tc.set(&m)

			var rep doctorReport
			checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})

			checks := rep.at(secModels).Checks
			if len(checks) != 1 {
				t.Fatalf("checks = %+v, want exactly one — the gap row and nothing else. "+
					"Sizing rows drawn beside it read as a healthy model, which is what "+
					"the row exists to prevent", checks)
			}
			row := checks[0]
			if row.Status != statusWarn {
				t.Errorf("status = %v, want warn — the run owes an answer it doesn't have", row.Status)
			}
			if row.Model != "m" {
				t.Errorf("row.Model = %q, want m", row.Model)
			}
			if !strings.Contains(row.Detail, tc.want) {
				t.Errorf("detail = %q, want it to quote the failure (%q) so the two shapes stay distinguishable",
					row.Detail, tc.want)
			}
			// The label, not just the quoted status — the status text comes from
			// the fixture's own field value, so without this the two shapes are
			// interchangeable as far as the test is concerned.
			if !strings.Contains(row.Detail, tc.wantPrefix) {
				t.Errorf("detail = %q, want the %q label: a status came from a backend "+
					"that read the request, a dropped connection did not", row.Detail, tc.wantPrefix)
			}
			// The section must not ALSO claim nothing was probed. render()
			// replaces a section that has a Skipped string, so this would be the
			// whole operator-facing output.
			if got := rep.at(secModels).Skipped; got != "" {
				t.Errorf("section skipped as %q for a model that was probed", got)
			}
		})
	}
}

// The gap row is a curated check, so the probe's own finding about the same
// model must not print a second time in the Backend section. findingsWithOwnRow
// is hand-maintained coupling — a summary reworded on either side silently
// reintroduces the duplicate.
func TestDoctor_ChatProbeGapFindingsAreNotEchoed(t *testing.T) {
	for _, summary := range []string{
		"chat probe got no answer",
		"chat probe failed after this same model had already answered",
	} {
		if !findingHasOwnRow(summary) {
			t.Errorf("%q has no matching entry in findingsWithOwnRow — checkModelCapabilities renders it, so it "+
				"would print twice at two severities", summary)
		}
	}
	// ...and the backend-wide verdict is NOT one of them: it is a claim about
	// the backend, which no per-model row makes.
	if findingHasOwnRow("the backend stopped answering chat requests mid-probe") {
		t.Error("the backend-wide finding was suppressed; nothing else reports it")
	}
}

// The inverse: a model the run never actively probed must still produce no rows.
// Widening the render condition until every model prints an empty capability
// block is the failure mode on the other side.
func TestDoctor_UnprobedModelStillRendersNothing(t *testing.T) {
	var rep doctorReport
	checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{{ID: "m"}}})

	if got := rep.at(secModels).Checks; len(got) != 0 {
		t.Errorf("checks = %+v, want none for a model no active probe reached", got)
	}
	// ...and the section must SAY so, in words that mean it. With the probe-mode
	// gate gone this is the only thing standing between "no model had evidence"
	// and a Models heading with nothing under it — the same silence the gate was
	// removed for producing — and render() replaces the whole section with this
	// one string, so a message asserting the opposite would be the entire
	// operator-facing output.
	if got := rep.at(secModels).Skipped; !strings.Contains(got, "no chat models") {
		t.Errorf("empty Models section explains itself as %q, want it to say the table was withheld", got)
	}
}

// Every clause of hasCapabilityRows must be sufficient BY ITSELF, because each
// one is the sole evidence for a row that would otherwise vanish. Testing them
// in combination proves nothing: two clauses set together mask each other, and
// every other test in this file that reaches this predicate sets at least two.
//
// Attribution is asserted here too. Every row must name its model in check.Model,
// and without that a multi-model catalog renders "context window  32768 (from
// runner)" with nothing saying which model it belongs to — the positive half of
// the contract hasCapabilityRows exists to serve, where
// TestDoctor_UnprobedModelStillRendersNothing covers only the negative half.
func TestDoctor_EveryCapabilityRowIsItsOwnEvidence(t *testing.T) {
	tests := []struct {
		clause string
		set    func(*probe.Model)
		row    string
	}{
		{"ToolsAccepted", func(m *probe.Model) { m.ToolsAccepted = truePtr() }, "tools accepted"},
		{"ToolUseUndetermined", func(m *probe.Model) { m.ToolUseUndetermined = "HTTP 500" }, "tools accepted"},
		{"ReasoningEmitted", func(m *probe.Model) { m.ReasoningEmitted = truePtr() }, "reasoning emitted"},
		{"ReasoningEffortAccepted", func(m *probe.Model) { m.ReasoningEffortAccepted = truePtr() }, "reasoning_effort accepted"},
		{"MaxInputImages", func(m *probe.Model) { m.MaxInputImages = 4 }, "image input accepted"},
		{"CachedTokens", func(m *probe.Model) { m.CachedTokens = truePtr() }, "cached-token reporting"},
		{"ContextWindow", func(m *probe.Model) { m.ContextWindow = 32768 }, "context window"},
		{"MaxOutputTokens", func(m *probe.Model) { m.MaxOutputTokens = 8192 }, "max output tokens"},
		{"RejectsMaxTokens", func(m *probe.Model) { m.RejectsMaxTokens = truePtr() }, "request shape"},
	}
	for _, tc := range tests {
		t.Run(tc.clause, func(t *testing.T) {
			m := probe.Model{ID: "solo"}
			tc.set(&m)

			// A model with NOTHING to say goes first. The loop must skip it and
			// carry on; with a one-element slice `continue` and `break` are the
			// same statement, and `break` truncates the whole table at the first
			// model outside the fan-out cap — every model after it loses its
			// header and rows, which is the silence this table exists to end.
			var rep doctorReport
			checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{{ID: "quiet"}, m}})

			checks := rep.at(secModels).Checks
			if len(checks) == 0 {
				t.Fatalf("%s alone rendered no rows — the clause is droppable, or a preceding "+
					"evidence-free model truncated the table", tc.clause)
			}
			// Exactly its own row and no other, attributed to the model that
			// established it. "the expected row is present" is only half the
			// predicate: the row guards are a second copy of hasCapabilityRows,
			// and loosening one of theirs — `> 0` to `>= 0` on an unsigned
			// field, say — prints `image input accepted  cap 0 image(s)/prompt`
			// or `context window  0 (from )` beside whatever the model DID
			// establish. Nothing else in this file checks absence.
			var got []string
			for _, c := range checks {
				got = append(got, c.Label)
				if c.Model != "solo" {
					t.Errorf("row %q is attributed to %q, want %q — an unattributed row is a row an "+
						"operator cannot act on, and --json consumers group on this field", c.Label, c.Model, "solo")
				}
				// A label carrying its own indentation is the shape this
				// replaced; the field is the attribution now.
				if c.Label != strings.TrimSpace(c.Label) {
					t.Errorf("row label %q carries padding — grouping belongs in check.Model", c.Label)
				}
			}
			if len(got) != 1 || got[0] != tc.row {
				t.Errorf("%s alone rendered %v, want exactly [%q]", tc.clause, got, tc.row)
			}
		})
	}
}

// The numeric clauses' boundaries. The table above uses 4 / 32768 / 8192, which
// leaves `> 0` and `> 1` indistinguishable — and the realistic value is exactly
// 1: a backend that accepts one image per prompt is the common vision-model cap,
// and it would drop out of the table entirely.
func TestDoctor_CapabilityRowsAtTheirBoundary(t *testing.T) {
	tests := []struct {
		clause string
		set    func(*probe.Model)
		row    string
	}{
		{"MaxInputImages", func(m *probe.Model) { m.MaxInputImages = 1 }, "image input accepted"},
		{"ContextWindow", func(m *probe.Model) { m.ContextWindow = 1 }, "context window"},
		{"MaxOutputTokens", func(m *probe.Model) { m.MaxOutputTokens = 1 }, "max output tokens"},
	}
	for _, tc := range tests {
		t.Run(tc.clause, func(t *testing.T) {
			m := probe.Model{ID: "solo"}
			tc.set(&m)

			var rep doctorReport
			checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})

			checks := rep.at(secModels).Checks
			if len(checks) != 1 || checks[0].Label != tc.row {
				t.Errorf("%s = 1 rendered %+v, want exactly %q", tc.clause, checks, tc.row)
			}
		})
	}
}

// Non-chat models are excluded from the chat-capability table. That filter was
// not load-bearing while the probe-mode gate returned first — no non-chat model
// carried the active-probe evidence the old guard required. Removing the gate
// makes it the only thing keeping an embedding or image model out, and passive
// metadata (a models.dev context window) is exactly what such a model has.
func TestDoctor_NonChatModelsStayOutOfTheCapabilityTable(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*probe.Model)
	}{
		{"embedding", func(m *probe.Model) { m.Embedding = true }},
		{"image", func(m *probe.Model) { m.ImageModel = true }},
		{"unsupported output", func(m *probe.Model) { m.Unsupported = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := probe.Model{ID: "solo", ContextWindow: 32768, MaxOutputTokens: 8192}
			tc.set(&m)

			var rep doctorReport
			checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})

			if got := rep.at(secModels).Checks; len(got) != 0 {
				t.Errorf("a %s model rendered chat-capability rows: %+v", tc.name, got)
			}
		})
		// The filter must SKIP the model, not stop the table. With one element
		// those are the same statement, and this is the realistic ordering:
		// discovery sorts ids, so an embedding model (bge-…, e5-…) lands ahead
		// of the chat models on most backends. Turning the skip into a stop
		// empties the whole section on a live catalog.
		t.Run(tc.name+"/first_of_several", func(t *testing.T) {
			nonChat := probe.Model{ID: "aaa-non-chat", ContextWindow: 32768}
			tc.set(&nonChat)
			chat := probe.Model{ID: "zzz-chat", ContextWindow: 32768, MaxOutputTokens: 8192}

			var rep doctorReport
			checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{nonChat, chat}})

			checks := rep.at(secModels).Checks
			if len(checks) == 0 {
				t.Fatalf("a leading %s model emptied the whole table", tc.name)
			}
			if checks[0].Model != "zzz-chat" {
				t.Errorf("first row belongs to %q, want the chat model — the non-chat one leaked in", checks[0].Model)
			}
			for _, c := range checks {
				if c.Model == "aaa-non-chat" {
					t.Errorf("the %s model rendered a row: %+v", tc.name, c)
				}
			}
		})
	}
}

// Two clauses guard on the pointed-to VALUE, not just non-nil-ness, because
// their rows do: `cached-token reporting` and `request shape` print only when
// the flag is true. Testing them with a true pointer and with nil leaves the
// dereference free — those are the two inputs on which `p != nil` and
// `p != nil && *p` agree. A false pointer is the input that separates them, and
// getting it wrong yields exactly the bare header row with nothing under it
// that hasCapabilityRows exists to prevent.
func TestDoctor_CapabilityRowsDereferenceTheirFlags(t *testing.T) {
	tests := []struct {
		clause string
		set    func(*probe.Model)
		row    string
	}{
		{"CachedTokens", func(m *probe.Model) { m.CachedTokens = falsePtr() }, "cached-token reporting"},
		{"RejectsMaxTokens", func(m *probe.Model) { m.RejectsMaxTokens = falsePtr() }, "request shape"},
	}
	for _, tc := range tests {
		t.Run(tc.clause+"/alone", func(t *testing.T) {
			m := probe.Model{ID: "solo"}
			tc.set(&m)

			var rep doctorReport
			checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})

			if got := rep.at(secModels).Checks; len(got) != 0 {
				t.Errorf("a false %s rendered %+v — the row itself prints only when true, so this is a "+
					"header with nothing under it", tc.clause, got)
			}
		})
		// hasCapabilityRows and the row guard are two copies of one predicate,
		// and the sole-field case above can only ever exercise the first — it
		// short-circuits before the row is reached. Set the false flag BESIDE
		// another clause and the row guard is what has to hold. Losing the
		// dereference there prints `cached-token reporting (cache_read_rate
		// would apply)` for a backend the probe found does NOT report cached
		// tokens: an operator priced for cache reads they will never be billed.
		t.Run(tc.clause+"/beside_another_clause", func(t *testing.T) {
			m := probe.Model{ID: "solo", ContextWindow: 32768}
			tc.set(&m)

			var rep doctorReport
			checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})

			for _, c := range rep.at(secModels).Checks {
				if strings.TrimSpace(c.Label) == tc.row {
					t.Errorf("%q rendered for a FALSE %s — the row asserts a capability the probe "+
						"determined is absent", tc.row, tc.clause)
				}
			}
		})
	}
}

// A model with NOTHING to report contributes nothing — no rows, and so no
// heading, since render draws one only from a row that names the model.
//
// This used to be a pre-check (hasCapabilityRows) that restated the row
// conditions once up front, which is how the two copies could disagree. The
// property is the same; it is now a consequence of the row guards rather than a
// second statement of them, so this test is what stands in for that predicate.
func TestDoctor_AModelWithNoEvidenceContributesNothing(t *testing.T) {
	var rep doctorReport
	checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{
		{ID: "quiet"},
		{ID: "loud", ContextWindow: 32768},
		{ID: "also-quiet"},
	}})

	checks := rep.at(secModels).Checks
	if len(checks) != 1 {
		t.Fatalf("checks = %+v, want exactly the one row the one model with evidence establishes", checks)
	}
	if checks[0].Model != "loud" {
		t.Errorf("row belongs to %q, want %q", checks[0].Model, "loud")
	}

	// A quiet model must not surface through render either — a heading with no
	// rows under it reads as "probed, nothing wrong", which is the opposite of
	// what it means.
	var out bytes.Buffer
	rep.render(&out)
	for _, quiet := range []string{"quiet", "also-quiet"} {
		if strings.Contains(out.String(), quiet) {
			t.Errorf("a model with no evidence rendered a heading:\n%s", out.String())
		}
	}
}

// ND9-c's one behaviour change, recorded so it is a decision rather than a
// discovery: a model carrying ONLY ToolCallsEmitted now renders its emission
// row. Under the old pre-check it rendered nothing, because that predicate
// deliberately had no clause for this field.
//
// Rendering it is the better answer — the row has evidence behind it — and the
// state is unreachable from the probe anyway, which is now asserted where it is
// actually true: TestCapability_EmissionVerdictNeverWithoutAcceptance in
// internal/probe. That is a statement about what capability.go writes, not
// about what doctor draws, and it was only ever here because doctor had a
// second copy of the row conditions to keep in step.
func TestDoctor_ToolCallsEmittedAloneRendersItsOwnRow(t *testing.T) {
	m := probe.Model{ID: "m", ToolCallsEmitted: truePtr()}

	var rep doctorReport
	checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})

	checks := rep.at(secModels).Checks
	if len(checks) != 1 || checks[0].Label != "tool calls emitted" || checks[0].Model != "m" {
		t.Errorf("checks = %+v, want exactly the emission row attributed to m", checks)
	}
}

// Sizing comes from the runner or models.dev, both of which are populated on a
// PASSIVE run, so the rows that carry it must render without an active probe.
// The whole table used to be gated on ModeFull, which withheld exactly these.
func TestDoctor_PassiveMetadataStillRendersSizingRows(t *testing.T) {
	m := probe.Model{
		ID:              "m",
		ContextWindow:   32768,
		MaxOutputTokens: 8192,
		Origins: map[string]probe.Origin{
			"context_window":    probe.OriginRunner,
			"max_output_tokens": probe.OriginCatalog,
		},
	}

	var rep doctorReport
	checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})

	labels := map[string]string{}
	for _, c := range rep.at(secModels).Checks {
		labels[strings.TrimSpace(c.Label)] = c.Detail
	}
	if got, ok := labels["context window"]; !ok || !strings.Contains(got, "32768") || !strings.Contains(got, "runner") {
		t.Errorf("context window row = %q (present=%v), want the value and its origin", got, ok)
	}
	if got, ok := labels["max output tokens"]; !ok || !strings.Contains(got, "8192") || !strings.Contains(got, "models.dev") {
		t.Errorf("max output tokens row = %q (present=%v), want the value and its origin", got, ok)
	}
	// The capability rows have no evidence on a passive run and must stay absent.
	for _, absent := range []string{"tools accepted", "reasoning emitted", "reasoning_effort accepted"} {
		if _, ok := labels[absent]; ok {
			t.Errorf("%q row rendered with no active probe behind it", absent)
		}
	}
}

// The Models table used to fake its parent/child structure twice over: a
// synthetic `{Label: m.ID, Status: statusOK}` row per model, and two-space
// padding baked into every child label. Both are gone; check.Model carries it.
//
// Asserted through render because that is where the regression would show —
// a Model field nothing reads is a field that silently stops working.
func TestDoctor_ModelsTableGroupsWithoutASyntheticHeader(t *testing.T) {
	first := probe.Model{ID: "alpha", ContextWindow: 32768, ToolsAccepted: falsePtr()}
	second := probe.Model{ID: "beta", MaxOutputTokens: 8192}

	var rep doctorReport
	checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{first, second}})

	// No row may claim a status it did not establish. The old header asserted
	// statusOK for a model whose very next row could be a warn or a fail, so
	// the table printed `ok  alpha` directly above `FAIL  tools accepted`.
	for _, c := range rep.at(secModels).Checks {
		if c.Label == c.Model {
			t.Errorf("row %+v is a synthetic header — it asserts a status about a model rather than "+
				"about a check, and tally()/--json both count it as a real row", c)
		}
	}

	var out bytes.Buffer
	rep.render(&out)
	got := out.String()

	// The heading appears once per model, not once per row.
	for _, id := range []string{"alpha", "beta"} {
		if n := strings.Count(got, "\n  "+id+"\n"); n != 1 {
			t.Errorf("model heading %q appears %d times, want 1:\n%s", id, n, got)
		}
	}
	// Order is preserved and each model's rows sit under its own heading.
	alpha, beta := strings.Index(got, "\n  alpha\n"), strings.Index(got, "\n  beta\n")
	tools, maxOut := strings.Index(got, "tools accepted"), strings.Index(got, "max output tokens")
	if !(alpha < tools && tools < beta && beta < maxOut) {
		t.Errorf("rows are not grouped under their own model heading:\n%s", got)
	}
	// Children are indented BELOW their heading. Without this the label's own
	// padding could come back and nothing would notice.
	if !strings.Contains(got, "\n    ok    context window") {
		t.Errorf("child rows are not indented under the model heading:\n%s", got)
	}
	// A hint under a per-model row follows its row, not the deployment-level
	// indent. The two are indistinguishable on a model-less row (2+8 == 10), so
	// TestDoctor_NonModelSectionsRenderUnchanged cannot see this and reverting
	// the indent to the old fixed "          " is invisible without it.
	if !strings.Contains(got, "\n            clients offering tools[]") {
		t.Errorf("a hint under a per-model row is not indented to match it:\n%s", got)
	}
}

// A deployment-level row IS the empty-model case, and the two entry points must
// agree because they are one implementation — doctorReport.ok/warn/fail/verdict
// delegate to the modelChecks recorder.
//
// Both halves are load-bearing. The delegation is what stops the two from
// drifting; the two-fragment detail is what exercises the join at all, since
// every call site in doctor_backend.go passes zero or one fragment today, and
// an unexercised separator is one a future two-fragment caller inherits blind.
func TestDoctor_RecordersAgreeAndJoinTheirDetail(t *testing.T) {
	var rep doctorReport
	rep.ok(secBackend, "plain", "a", "b")
	rep.forModel(secBackend, "m").ok("scoped", "a", "b")
	rep.verdict(secBackend, "plain verdict", false, "hint", "a", "b")
	rep.forModel(secBackend, "m").verdict("scoped verdict", false, "hint", "a", "b")

	for _, c := range rep.at(secBackend).Checks {
		if c.Detail != "a b" {
			t.Errorf("%q detail = %q, want %q — the fragments are joined with a single space", c.Label, c.Detail, "a b")
		}
		if c.Label == "plain verdict" || c.Label == "scoped verdict" {
			if c.Status != statusFail || c.Hint != "hint" {
				t.Errorf("%q = {%v %q}, want a fail carrying its hint", c.Label, c.Status, c.Hint)
			}
		}
	}
	// The only thing that may differ between them.
	if got := rep.at(secBackend).Checks[0].Model; got != "" {
		t.Errorf("a deployment-level row carries Model %q, want empty", got)
	}
	if got := rep.at(secBackend).Checks[1].Model; got != "m" {
		t.Errorf("a per-model row carries Model %q, want %q", got, "m")
	}
}

// The `tools accepted` row's detail is forcedChoiceNote(m) — the qualifier
// saying tools work under tool_choice:"auto" while "required" is rejected or
// silently ignored. Dropping it renders a bare `ok  tools accepted`, which is
// the exact false negative this command exists to prevent. internal/probe
// covers the same case, but against rep.Findings, so the TABLE's rendering of
// it is unguarded without this.
//
// Only the ok branch carries a note, by design: the qualifier is about tools
// that ARE accepted, so forcedChoiceNote withholds it when they aren't. That
// half is asserted too — a rejecting backend must not be described as working
// "via auto". (verdict's fail-branch detail is exercised directly in
// TestDoctor_RecordersAgreeAndJoinTheirDetail; this call site has none to pass.)
func TestDoctor_ToolsAcceptedRowKeepsTheForcedChoiceNote(t *testing.T) {
	tests := []struct {
		name string
		set  func(*probe.Model)
		want string
	}{
		{"required rejected", func(m *probe.Model) {
			m.ForcedToolChoiceAccepted, m.ForcedToolChoice = falsePtr(), falsePtr()
		}, `"required" is rejected`},
		{"required accepted but ignored", func(m *probe.Model) {
			m.ForcedToolChoiceAccepted, m.ForcedToolChoice = truePtr(), falsePtr()
		}, "accepted but ignored"},
	}
	toolsRow := func(t *testing.T, m probe.Model) check {
		t.Helper()
		var rep doctorReport
		checkModelCapabilities(&rep, &probe.Report{Models: []probe.Model{m}})
		for _, c := range rep.at(secModels).Checks {
			if c.Label == "tools accepted" {
				return c
			}
		}
		t.Fatalf("no tools-accepted row: %+v", rep.at(secModels).Checks)
		return check{}
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			row := toolsRow(t, func() probe.Model {
				m := probe.Model{ID: "m", ToolsAccepted: truePtr()}
				tc.set(&m)
				return m
			}())
			if row.Status != statusOK {
				t.Errorf("status = %v, want ok — the backend does take tools[]", row.Status)
			}
			if !strings.Contains(row.Detail, tc.want) {
				t.Errorf("detail = %q, want it to mention %q — the row states a verdict the "+
					"forced-choice leg qualifies", row.Detail, tc.want)
			}

			// The same forced-choice fields on a backend that refuses tools[]
			// outright must NOT produce the qualifier: there is no "via auto"
			// to describe, and saying so would read as partial support.
			rejected := toolsRow(t, func() probe.Model {
				m := probe.Model{ID: "m", ToolsAccepted: falsePtr()}
				tc.set(&m)
				return m
			}())
			if rejected.Status != statusFail {
				t.Errorf("status = %v, want fail", rejected.Status)
			}
			if rejected.Detail != "" {
				t.Errorf("detail = %q on a backend that rejects tools[], want none", rejected.Detail)
			}
		})
	}
}

// render draws a heading only for rows that name a model, so a deployment-level
// row in the same section must not produce a blank one.
//
// Latent today — checkModelCapabilities is the only writer to the Models
// section — which is exactly why it is worth pinning: the guard reads as
// redundant, and the moment anything adds an unattributed row here a bare
// two-space line appears in the middle of the table with nothing going red.
func TestDoctor_AnUnattributedRowDrawsNoHeading(t *testing.T) {
	var rep doctorReport
	rep.add(secModels, check{Model: "alpha", Label: "context window", Status: statusOK})
	rep.add(secModels, check{Label: "catalog refreshed", Status: statusOK})
	rep.add(secModels, check{Model: "beta", Label: "context window", Status: statusOK})

	var out bytes.Buffer
	rep.render(&out)

	for _, line := range strings.Split(out.String(), "\n") {
		if line != "" && strings.TrimSpace(line) == "" {
			t.Errorf("render emitted a blank heading line %q:\n%s", line, out.String())
		}
	}
	// And the row itself still renders, at the deployment-level indent.
	if !strings.Contains(out.String(), "\n  ok    catalog refreshed\n") {
		t.Errorf("the unattributed row lost its own line:\n%s", out.String())
	}
}

// Sections whose rows are about the deployment rather than a model must render
// exactly as before — the grouping is additive, and an indent that shifted
// everywhere would be an operator-visible break for no reason.
func TestDoctor_NonModelSectionsRenderUnchanged(t *testing.T) {
	var rep doctorReport
	rep.ok(secBackend, "reachable", "200 OK")
	rep.warn(secBackend, "slow", "check the network", "1.2s")

	var out bytes.Buffer
	rep.render(&out)
	got := out.String()

	for _, want := range []string{
		"  ok    reachable   200 OK\n",
		"  warn  slow   1.2s\n",
		"          check the network\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered output lost %q:\n%s", want, got)
		}
	}
	// No check line may carry the child indent. Matched on the glyph rather
	// than on leading whitespace alone, since a hint line is indented further
	// still and would make a bare prefix test vacuous.
	for line := range strings.SplitSeq(got, "\n") {
		for _, g := range []string{"ok  ", "warn", "FAIL"} {
			if strings.HasPrefix(line, "    "+g) {
				t.Errorf("a model-less row got the child indent: %q", line)
			}
		}
	}
}

// The downgrade itself, which nothing exercised. Every other test either passes
// --yes or points at a local backend, so confirmProbeCost always returned at
// its first guard — meaning the branch this whole change is about (a CI job
// silently dropping to passive against a metered backend) was never executed by
// the suite that claims to cover it. Asserting the mode is also what pins the
// operator-facing wording, which is the only signal that run gets.
func TestDoctor_NonInteractiveMeteredBackendDowngradesToPassive(t *testing.T) {
	var out bytes.Buffer
	p := newPrompter(strings.NewReader(""), &out, true /*nonInteractive*/, false /*assumeYes*/)

	got := confirmProbeCost(t.Context(), probe.ModeFull, "https://api.example.com/v1",
		doctorFlags{probeMode: "full"}, p)

	if got != probe.ModePassive {
		t.Fatalf("mode = %v, want passive — an unattended run must not spend money on a metered backend", got)
	}
	// The operator's only notice of what just happened, and it is three lines
	// carrying three different things — assert each, or two of them are free.
	for _, want := range []string{
		"https://api.example.com/v1",    // which backend triggered it
		"not an interactive shell",      // why it fired — a bare URL explains nothing
		"capability probes are skipped", // what was actually given up
		"the rest of the exam still runs",
		"--yes", // the escape hatch
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("fallback notice is missing %q:\n%s", want, out.String())
		}
	}
}

// An operator who is TOLD the probe costs money and answers "no" must not get
// the metered probe anyway. This is the branch where the refusal is explicit,
// which makes ignoring it worse than the unattended case above — and it is a
// different branch, reached only when the shell IS interactive.
func TestDoctor_InteractiveDeclineDowngradesToPassive(t *testing.T) {
	var out bytes.Buffer
	p := newPrompter(strings.NewReader("n\n"), &out, false, false)
	p.assumeTTY = true

	got := confirmProbeCost(t.Context(), probe.ModeFull, "https://api.example.com/v1",
		doctorFlags{probeMode: "full"}, p)

	if got != probe.ModePassive {
		t.Fatalf("mode = %v, want passive — the operator declined the spend", got)
	}
	if !strings.Contains(out.String(), "costs money") {
		t.Errorf("the operator was never told why they were being asked:\n%s", out.String())
	}
	// The decline path prints its own fallback notice, separate from the
	// non-interactive one. Without it an operator who says no is told nothing
	// about what they just gave up.
	if !strings.Contains(out.String(), "the rest of the exam still runs") {
		t.Errorf("decline notice does not say the exam continues:\n%s", out.String())
	}
}

// Answering yes keeps the full probe — the other half of the same branch, so
// "always downgrade" can't satisfy the test above. Pressing Enter is a third
// case and not a duplicate of it: confirm's DEFAULT is what Enter returns and
// what the [Y/n] hint advertises, and flipping that default turns Enter into a
// silent downgrade — the same defect, moved from CI into the interactive path.
func TestDoctor_InteractiveAcceptKeepsFullProbe(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string // substring the prompt must advertise
	}{
		{"explicit yes", "y\n", "[Y/n]"},
		{"bare enter takes the default", "\n", "[Y/n]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			p := newPrompter(strings.NewReader(tc.input), &out, false, false)
			p.assumeTTY = true

			if got := confirmProbeCost(t.Context(), probe.ModeFull, "https://api.example.com/v1",
				doctorFlags{probeMode: "full"}, p); got != probe.ModeFull {
				t.Errorf("mode = %v, want full — the operator agreed to the spend", got)
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("prompt does not advertise %q as the default:\n%s", tc.want, out.String())
			}
		})
	}
}

// confirmProbeCost's RETURN VALUE has to reach the interrogation. Every other
// test here calls the function directly, and every end-to-end doctor test points
// at 127.0.0.1 — where IsLocalTarget returns at the first guard and the
// assignment has no observable effect. So `mode = confirmProbeCost(...)` could
// be dropped to `_ = confirmProbeCost(...)` with the whole suite green, and an
// operator who declined the spend would get the metered probe anyway.
//
// 0.0.0.0 is the lever: it is not loopback, private, or link-local, so
// IsLocalTarget says "not local", while a dial to it still reaches the local
// listener. That makes a real downgrade observable — the active capability
// probes are POSTs, and a passive run sends none.
func TestDoctor_DeclinedProbeActuallySkipsTheInference(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	var posts int
	f.onRequest = func(r *http.Request) {
		// The boot-check /v1/responses probe is a POST that runs no
		// inference, which is why a passive run still sends it.
		if r.Method == http.MethodPost && !strings.HasSuffix(r.URL.Path, "/responses") {
			posts++
		}
	}
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m"})

	flags := doctorFlagsFor(path)
	flags.assumeYes = false // the whole point: let the cost gate run
	flags.baseURL = strings.Replace(f.URL(), "127.0.0.1", "0.0.0.0", 1)
	run := runDoctorT(t, flags)

	if !strings.Contains(run.text(), "the rest of the exam still runs") {
		t.Fatalf("the cost gate never fired — the fixture no longer looks metered:\n%s", run.text())
	}
	if posts != 0 {
		t.Errorf("%d inference POSTs after declining the probe — the downgraded mode never reached "+
			"probe.Interrogate", posts)
	}
}

// The other half: with --yes the same non-local backend DOES get probed, so
// "never probe" can't satisfy the test above.
func TestDoctor_AcceptedProbeStillSendsInference(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	var posts int
	f.onRequest = func(r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
		}
	}
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m"})

	flags := doctorFlagsFor(path) // assumeYes is true here
	flags.baseURL = strings.Replace(f.URL(), "127.0.0.1", "0.0.0.0", 1)
	runDoctorT(t, flags)

	if posts == 0 {
		t.Error("no inference POSTs with --yes — the full probe never ran")
	}
}

// assumeTTY is a test lever and must never outrank the real one: --non-interactive
// says a human is not there to answer, and a lever that overrode it would let a
// test paper over a prompt that blocks forever in production.
func TestPrompter_SilentOutranksAssumeTTY(t *testing.T) {
	p := newPrompter(strings.NewReader(""), &bytes.Buffer{}, true /*nonInteractive*/, false)
	p.assumeTTY = true

	if p.interactive() {
		t.Error("interactive() = true under --non-interactive")
	}
}

// The real TTY detection assumeTTY substitutes for.
//
// The *os.File case is the one that matters and the one a strings.Reader cannot
// reach. Production always passes os.Stdin, which is always an *os.File — so
// `ok` alone and `ok && term.IsTerminal(…)` agree on every input this suite can
// build (both false, since a strings.Reader is never a file) and disagree on
// every input production builds. Dropping the IsTerminal half is therefore
// invisible to a reader-only test and inverts doctor's behaviour in CI: there is
// no --non-interactive flag on doctor, so interactive() would report true, the
// downgrade branch would never fire, and confirm's `true` default on EOF would
// run the full metered probe unattended against a paid backend.
func TestPrompter_NonTerminalIsNotInteractive(t *testing.T) {
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = devNull.Close() })
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })

	tests := []struct {
		name string
		in   io.Reader
	}{
		{"os.DevNull is a file but not a terminal", devNull},
		{"a pipe is a file but not a terminal", r},
		{"a strings.Reader is not a file at all", strings.NewReader("")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newPrompter(tc.in, &bytes.Buffer{}, false /*not silent*/, false)
			if p.interactive() {
				t.Error("interactive() = true — doctor would prompt where nobody can answer")
			}
		})
	}
}

// --probe=none and --probe=passive are the operator's own choice and must pass
// through untouched. Without the mode guard, `--probe=none` against a remote
// backend gets silently upgraded to passive in a script, and in an interactive
// shell prompts about the cost of a run that sends no inference requests at all.
func TestDoctor_ProbeCostConfirmationLeavesNonFullModesAlone(t *testing.T) {
	for _, mode := range []probe.Mode{probe.ModeNone, probe.ModePassive} {
		t.Run(string(mode), func(t *testing.T) {
			var out bytes.Buffer
			p := newPrompter(strings.NewReader(""), &out, true, false)

			if got := confirmProbeCost(t.Context(), mode, "https://api.example.com/v1", doctorFlags{}, p); got != mode {
				t.Errorf("mode = %v, want %v unchanged", got, mode)
			}
			if out.Len() != 0 {
				t.Errorf("prompted about the cost of a run that sends no inference:\n%s", out.String())
			}
		})
	}
}

// The two guards that must keep the full probe: an explicit --yes, and a local
// backend (free, so there is nothing to confirm).
func TestDoctor_ProbeCostConfirmationSkippedWhenFree(t *testing.T) {
	tests := []struct {
		name string
		base string
		f    doctorFlags
	}{
		{"assume yes", "https://api.example.com/v1", doctorFlags{assumeYes: true}},
		{"local target", "http://127.0.0.1:8000/v1", doctorFlags{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			p := newPrompter(strings.NewReader(""), &out, true, tc.f.assumeYes)
			if got := confirmProbeCost(t.Context(), probe.ModeFull, tc.base, tc.f, p); got != probe.ModeFull {
				t.Errorf("mode = %v, want full", got)
			}
			if out.Len() != 0 {
				t.Errorf("printed a cost notice for a run that costs nothing:\n%s", out.String())
			}
		})
	}
}

// The operational defect this whole gate removal is about: confirmProbeCost
// downgrades full→passive on a metered backend in a non-interactive shell, and
// the comparison then never ran — so a CI job got a clean bill of health for a
// check that was never computed. The mismatch here needs no active evidence
// (Kronk publishes admission capacity through plain discovery), so a passive run
// has everything it needs to report it.
func TestDoctor_PassiveRunStillComparesConfigToBackend(t *testing.T) {
	f := kronkCapacityBackend(t, 8)
	path := capacityDoctorConfig(t, f.URL(), 16, map[string]int{"Qwen3-8B-Q8_0": 0})

	flags := doctorFlagsFor(path)
	flags.probeMode = "passive"
	run := runDoctorT(t, flags)

	run.mustContain(t, "max_active_tickets", "admits 8")
	if strings.Contains(run.text(), "All checks passed") {
		t.Errorf("passive run reported a clean bill of health over a real mismatch:\n%s", run.text())
	}
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — the mismatch is a fail in either probe mode", run.code)
	}
	// Scope, so the next reader doesn't take this for more than it is: the
	// fixture declares no `context:` block, so compareConfigToBackend's
	// `if !hasCtx { continue }` returns before compareToolUse / compareReasoning
	// / compareModalities. Those three read probe-only fields and are no-ops on a
	// passive run by design. This case therefore establishes compareCapacity
	// only; its two siblings get their own cases below.
	if _, hasCtx := mustLoadConfig(t, path).Zs.ModelContextFor("Qwen3-8B-Q8_0"); hasCtx {
		t.Fatal("fixture grew a context: block — this test now claims more coverage than it has")
	}
}

// compareWindows in passive mode. Its evidence is the runner's context window,
// which discovery publishes without any inference request — so re-gating it on
// ModeFull would silently stop reporting a cap that makes the model unroutable.
func TestDoctor_PassiveRunComparesWindows(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	// A max_output_tokens at or above the window: the reservation is
	// input+output, so nothing fits and this node is never selected.
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m", maxOut: "4096"})

	flags := doctorFlagsFor(path)
	flags.probeMode = "passive"
	run := runDoctorT(t, flags)

	run.mustContain(t, "context.max_output_tokens", "context_window is 4096")
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — an unroutable cap is a fail in either probe mode:\n%s", run.code, run.text())
	}
}

// compareGlobalCapacity in passive mode. llama.cpp's /props.total_slots comes
// from the fingerprint, which every mode runs.
func TestDoctor_PassiveRunComparesGlobalCapacity(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.totalSlots = 4
	path := capacityDoctorConfigFor(t, "llamacpp", f.URL(), 16, "org/m")

	flags := doctorFlagsFor(path)
	flags.probeMode = "passive"
	runDoctorT(t, flags).mustContain(t, "zs.max_active_tickets", "reports 4 slots")
}

// --probe=none runs the same check pipeline. Removing the mode gates made the
// Models table and the config-vs-backend comparison newly reachable there, and
// nothing exercised that path at all — a mode whose whole contract is "read the
// model list and stop" must not start asserting things about the backend.
func TestDoctor_ProbeNoneStillRunsTheComparison(t *testing.T) {
	f := kronkCapacityBackend(t, 8)
	path := capacityDoctorConfig(t, f.URL(), 16, map[string]int{"Qwen3-8B-Q8_0": 0})

	flags := doctorFlagsFor(path)
	flags.probeMode = "none"
	run := runDoctorT(t, flags)

	if run.code == 2 {
		t.Fatalf("--probe=none is a usage error:\n%s", run.text())
	}
	// It must still compute the comparison — the same mismatch the passive case
	// reports, on evidence that needs no probe at all. Without this the test
	// passes against a build that prints an empty report and exits 0.
	run.mustContain(t, "max_active_tickets", "admits 8")
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1:\n%s", run.code, run.text())
	}
	// And it must not claim a capability verdict it has no evidence for —
	// those rows are what the probe would have established.
	for _, forbidden := range []string{"tools accepted", "reasoning emitted", "rejects image input"} {
		if strings.Contains(run.text(), forbidden) {
			t.Errorf("--probe=none asserted %q with no probe behind it:\n%s", forbidden, run.text())
		}
	}
}

func mustLoadConfig(t *testing.T, path string) *config.Config {
	t.Helper()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return cfg
}

// compareModalities is the one comparison whose evidence has to be the active
// probe, because "the backend rejects image input" is a statusFail and
// m.InputModalities is also written by the runner and by models.dev. A model
// card is not proof about THIS deployment. The nil guard it used to carry
// couldn't tell the two apart; it only looked sufficient because the outer
// probe-mode gate returned first.
func TestDoctor_ModalityFailNeedsProbeEvidence(t *testing.T) {
	declaresImage := config.ModelContextConfig{InputModalities: []string{"text", "image"}}

	// Every non-probe Origin declared in internal/probe/report.go. Hand-listed
	// because the package publishes no registry of them, which means this list
	// stops being exhaustive the day a sixth is added — say so rather than let
	// the next reader assume it self-maintains.
	for _, origin := range []probe.Origin{
		probe.OriginNone, probe.OriginHF, probe.OriginCatalog, probe.OriginRunner, probe.OriginConfig,
	} {
		t.Run(string(origin)+"-is-not-evidence", func(t *testing.T) {
			m := probe.Model{
				ID:              "m",
				InputModalities: []string{"text"},
				Origins:         map[string]probe.Origin{"input_modalities": origin},
			}
			var rep doctorReport
			compareModalities(&rep, "m", declaresImage, &m)
			if len(rep.Mismatches) != 0 {
				t.Errorf("asserted the backend rejects images on %s evidence: %+v", origin, rep.Mismatches)
			}
		})
	}

	m := probe.Model{
		ID:              "m",
		InputModalities: []string{"text"},
		Origins:         map[string]probe.Origin{"input_modalities": probe.OriginProbe},
	}
	var rep doctorReport
	compareModalities(&rep, "m", declaresImage, &m)
	if len(rep.Mismatches) != 1 || rep.Mismatches[0].Status != statusFail {
		t.Fatalf("mismatches = %+v, want one fail — the probe DID establish this", rep.Mismatches)
	}
	if rep.Mismatches[0].Field != "context.input_modalities" {
		t.Errorf("field = %q, want context.input_modalities", rep.Mismatches[0].Field)
	}

	// The other two clauses of the same guard, each with probe-grade evidence
	// so the origin test can't be what carries them. Both of these are the
	// ORDINARY case — a correctly-declared vision model, and a text-only model
	// the operator never claimed images for — and dropping either clause turns
	// every one of them into a spurious FAIL and a non-zero exit.
	t.Run("probe agrees the backend takes images", func(t *testing.T) {
		agrees := probe.Model{
			ID:              "m",
			InputModalities: []string{"text", "image"},
			Origins:         map[string]probe.Origin{"input_modalities": probe.OriginProbe},
		}
		var rep doctorReport
		compareModalities(&rep, "m", declaresImage, &agrees)
		if len(rep.Mismatches) != 0 {
			t.Errorf("failed a correctly-declared vision model: %+v", rep.Mismatches)
		}
	})
	t.Run("config never claimed image", func(t *testing.T) {
		textOnly := config.ModelContextConfig{InputModalities: []string{"text"}}
		rejects := probe.Model{
			ID:              "m",
			InputModalities: []string{"text"},
			Origins:         map[string]probe.Origin{"input_modalities": probe.OriginProbe},
		}
		var rep doctorReport
		compareModalities(&rep, "m", textOnly, &rejects)
		if len(rep.Mismatches) != 0 {
			t.Errorf("reported a modality mismatch the operator never declared: %+v", rep.Mismatches)
		}
	})
}

// max_input_images is the other half of compareModalities, and its comparison
// is strictly greater-than. A config declaring EXACTLY the backend's probed cap
// is the correct configuration — it is what the wizard writes — so an off-by-one
// to >= turns every correctly-sized deployment into a FAIL and a non-zero exit.
// Over by one is the real defect: the node trims to the declared value, so a
// prompt between the two limits still reaches the backend and 400s.
func TestDoctor_MaxInputImagesFailsOnlyWhenOverTheCap(t *testing.T) {
	tests := []struct {
		name     string
		declared uint64
		probed   uint64
		wantFail bool
	}{
		{"equal to the cap", 4, 4, false},
		{"under the cap", 2, 4, false},
		{"over the cap", 5, 4, true},
		{"backend published no cap", 5, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := config.ModelContextConfig{MaxInputImages: tc.declared}
			m := probe.Model{ID: "m", MaxInputImages: tc.probed}

			var rep doctorReport
			compareModalities(&rep, "m", c, &m)

			got := len(rep.Mismatches) > 0
			if got != tc.wantFail {
				t.Fatalf("mismatch reported = %v, want %v: %+v", got, tc.wantFail, rep.Mismatches)
			}
			if tc.wantFail && rep.Mismatches[0].Status != statusFail {
				t.Errorf("status = %v, want fail", rep.Mismatches[0].Status)
			}
		})
	}
}

// "Fix tool calling on the backend first" is an instruction, and the A/B may
// have observed nothing that warrants it: a reasoning model that spends the
// output budget thinking truncates BOTH legs at once, which is evidence about
// the probe's token cap and not about either route. Issuing the instruction
// anyway contradicts the tool probe in the same run.
func TestDoctor_InconclusiveABDoesNotBlameToolCalling(t *testing.T) {
	truncated := probe.PathResult{Verdict: probe.PathInconclusive,
		Detail: "turn 1 hit the 1024-token output cap before emitting a function_call"}

	var rep doctorReport
	checkResponsesPaths(&rep, &config.Config{}, &probe.Report{
		ResponsesPaths: &probe.ResponsesPathComparison{
			Model: "m", Native: truncated, Translated: truncated,
		},
	})

	hint := findCheckHint(t, &rep, "translate_responses_to_chat")
	if strings.Contains(hint, "Fix tool calling on the backend") {
		t.Errorf("hint = %q — blames tool calling for a turn that never finished", hint)
	}
	if !strings.Contains(hint, "not evidence that tool calling is broken") {
		t.Errorf("hint = %q, want it to say the comparison reached no verdict", hint)
	}
}

// A no-verdict native leg must not become a FAIL telling the operator to flip a
// working setting. doctor renders a recommendation as a config-vs-backend
// mismatch at statusFail, so an unearned recommendation here is an instruction,
// not a note — and following it costs previous_response_id and the reasoning
// knob on a route nothing observed failing.
func TestDoctor_InconclusiveNativeIsNotAConfigMismatch(t *testing.T) {
	var rep doctorReport
	checkResponsesPaths(&rep, &config.Config{}, &probe.Report{
		ResponsesPaths: &probe.ResponsesPathComparison{
			Model: "m",
			Native: probe.PathResult{Verdict: probe.PathInconclusive,
				Detail: "turn 1 hit the 1024-token output cap before emitting a function_call"},
			Translated: probe.PathResult{Verdict: probe.PathWorks},
		},
	})

	if len(rep.Mismatches) != 0 {
		t.Errorf("mismatches = %+v, want none — nothing established that the native route is wrong", rep.Mismatches)
	}
	hint := findCheckHint(t, &rep, "translate_responses_to_chat")
	if strings.Contains(hint, "Fix tool calling on the backend") {
		t.Errorf("hint = %q — the translated leg completed, so tool calling plainly works", hint)
	}
	if !strings.Contains(hint, "not evidence that tool calling is broken") {
		t.Errorf("hint = %q, want the no-verdict wording", hint)
	}
}

// On a provider the node always translates for, llm.openai.translate_responses_
// to_chat is inert — buildProvider wraps regardless. doctor renders a
// recommendation as a config-vs-backend mismatch at statusFail, i.e. as an
// instruction, so on these providers it would be telling the operator to change
// a setting that does nothing.
func TestDoctor_AlwaysTranslatingProviderHasNoSettingToChange(t *testing.T) {
	local := &config.Config{LLM: config.LLMConfig{Provider: "local"}}
	recommend := func(b bool) *bool { return &b }

	t.Run("probe recommends translation", func(t *testing.T) {
		var rep doctorReport
		checkResponsesPaths(&rep, local, &probe.Report{
			ResponsesPaths: &probe.ResponsesPathComparison{
				Model:      "m",
				Native:     probe.PathResult{Verdict: probe.PathBroken},
				Translated: probe.PathResult{Verdict: probe.PathWorks},
				Recommend:  recommend(true),
			},
		})
		if len(rep.Mismatches) != 0 {
			t.Errorf("mismatches = %+v, want none — the node already translates", rep.Mismatches)
		}
		got := findCheck(t, &rep, "translate_responses_to_chat")
		// The status is the whole message here: this node is configured
		// correctly and doing what the probe recommends. A warn would be
		// telling that operator to go change something.
		if got.Status != statusOK {
			t.Errorf("status = %v, want ok — the node already does what the probe recommends", got.Status)
		}
		if !strings.Contains(got.Detail, "no effect here") {
			t.Errorf("detail = %q, want it to say the setting is inert on this provider", got.Detail)
		}
	})

	t.Run("probe recommends the native route", func(t *testing.T) {
		// Worth telling the operator, but still not a setting to flip: this
		// provider's upstream has no /v1/responses to be native against.
		var rep doctorReport
		checkResponsesPaths(&rep, local, &probe.Report{
			ResponsesPaths: &probe.ResponsesPathComparison{
				Model:      "m",
				Native:     probe.PathResult{Verdict: probe.PathWorks},
				Translated: probe.PathResult{Verdict: probe.PathBroken},
				Recommend:  recommend(false),
			},
		})
		if len(rep.Mismatches) != 0 {
			t.Errorf("mismatches = %+v, want none — there is no setting that would take the native route", rep.Mismatches)
		}
		got := findCheck(t, &rep, "translate_responses_to_chat")
		if got.Status != statusWarn {
			t.Errorf("status = %v, want warn — worth knowing, but there is nothing to change", got.Status)
		}
		if !strings.Contains(got.Hint, "cannot take it") {
			t.Errorf("hint = %q, want it to say the provider can't use the recommended route", got.Hint)
		}
	})

	// The comparison still has to work where the setting is live — in BOTH
	// directions. The knob-on case is the one that separates "is the setting
	// inert on this provider" from "does this node translate": they agree
	// everywhere except here, where the second is true and the first is false,
	// so asking the wrong one suppresses the actionable FAIL and replaces it
	// with advice to adopt the provider the operator is already running.
	for _, tc := range []struct {
		name      string
		knob      *bool
		recommend *bool
	}{
		{name: "knob off, probe recommends translation", knob: recommend(false), recommend: recommend(true)},
		{name: "knob on, probe recommends native", knob: recommend(true), recommend: recommend(false)},
	} {
		t.Run("openai_passthrough/"+tc.name, func(t *testing.T) {
			cfg := &config.Config{LLM: config.LLMConfig{
				Provider: "openai_passthrough",
				OpenAI:   config.OpenAIConfig{TranslateResponsesToChat: tc.knob},
			}}
			var rep doctorReport
			checkResponsesPaths(&rep, cfg, &probe.Report{
				ResponsesPaths: &probe.ResponsesPathComparison{
					Model:      "m",
					Native:     probe.PathResult{Verdict: probe.PathWorks},
					Translated: probe.PathResult{Verdict: probe.PathWorks},
					Recommend:  tc.recommend,
				},
			})
			if len(rep.Mismatches) != 1 {
				t.Fatalf("mismatches = %+v, want 1 — the setting is live on this provider", rep.Mismatches)
			}
			if rep.Mismatches[0].Status != statusFail {
				t.Errorf("status = %v, want fail", rep.Mismatches[0].Status)
			}
		})
	}
}

// findCheck returns the first check whose label ends with name, so a test can
// assert on its status as well as its text.
func findCheck(t *testing.T, rep *doctorReport, name string) check {
	t.Helper()
	for _, sec := range rep.Sections {
		for _, c := range sec.Checks {
			if strings.HasSuffix(c.Label, name) {
				return c
			}
		}
	}
	t.Fatalf("no check labelled %q in %+v", name, rep.Sections)
	return check{}
}

// The instruction still has to fire when a route genuinely failed, or the fix
// above would have traded a false alarm for a missed one.
func TestDoctor_BrokenABStillBlamesToolCalling(t *testing.T) {
	broken := probe.PathResult{Verdict: probe.PathBroken,
		Detail: `turn 1 succeeded but returned no function_call (tool_choice: "required")`}

	var rep doctorReport
	checkResponsesPaths(&rep, &config.Config{}, &probe.Report{
		ResponsesPaths: &probe.ResponsesPathComparison{
			Model: "m", Native: broken, Translated: broken,
		},
	})

	hint := findCheckHint(t, &rep, "translate_responses_to_chat")
	if !strings.Contains(hint, "Fix tool calling on the backend") {
		t.Errorf("hint = %q — a route that answered and produced no call is a real failure", hint)
	}
}

// findCheckHint returns the hint of the first check whose label ends with name.
func findCheckHint(t *testing.T, rep *doctorReport, name string) string {
	t.Helper()
	for _, sec := range rep.Sections {
		for _, c := range sec.Checks {
			if strings.HasSuffix(c.Label, name) {
				return c.Hint
			}
		}
	}
	t.Fatalf("no check labelled %q in %+v", name, rep.Sections)
	return ""
}

// --- sizing ----------------------------------------------------------------

// An absent context.max_output_tokens is the common state and is not neutral,
// which is why doctor reports it even when nothing was discovered to compare
// against. Both consequences have to be named: callers that omit max_tokens are
// capped at the derived ceiling however big the window is, and callers that ask
// for more meet no cap here and 400 at the backend after escrow is open.
func TestDoctor_WarnsOnMissingMaxOutputTokens(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	f.hasResponses = true // else this untranslated config fails boot, and fails the exit code with it
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m"})

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.err != nil {
		t.Fatalf("doctor errored: %v", run.err)
	}
	run.mustContain(t, "context.max_output_tokens", "(not set) on 1 model(s)")
	// The row has to carry a number the operator can paste — ctx/4 of 4096.
	run.mustContain(t, "org/m → 1024")
	if run.code == 1 {
		t.Errorf("exit code = 1; a missing ceiling is a warning, not a failure")
	}
}

// A model with no `context:` block at all is the most complete way to be missing
// a ceiling, and used to be skipped entirely by the config-vs-backend pass.
func TestDoctor_WarnsOnMaxOutputWithNoContextBlock(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	noContext := `server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  models:
    "org/m":
      source: "hf:org/m"
      pricing: {input_rate: 0.5, output_rate: 1.5}
llm:
  provider: openai_passthrough
  openai:
    base_url: ` + f.URL() + "\n"
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(noContext), 0o600); err != nil {
		t.Fatal(err)
	}

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.err != nil {
		t.Fatalf("doctor errored: %v", run.err)
	}
	run.mustContain(t, "context.max_output_tokens", "(not set)")
}

// A cap at or above the window is unroutable rather than merely over-declared:
// the reservation is input+output, so no request with a non-empty prompt fits
// and the node is never selected. That is a failure, not a warning.
func TestDoctor_FailsOnMaxOutputAtOrAboveWindow(t *testing.T) {
	for _, maxOut := range []string{"4096", "8192"} {
		t.Run(maxOut, func(t *testing.T) {
			f := newFakeLLM(t, "org/m", 4096)
			path := writeDoctorConfig(t, doctorFixture{
				backend: f.URL(), model: "org/m", window: 4096, maxOut: maxOut,
			})

			run := runDoctorT(t, doctorFlagsFor(path))
			if run.err != nil {
				t.Fatalf("doctor errored: %v", run.err)
			}
			if run.code != 1 {
				t.Errorf("exit code = %d, want 1 — an unroutable ceiling is a failure", run.code)
			}
			run.mustContain(t, "context.max_output_tokens", "never selected")
		})
	}
}

// A sane ceiling produces neither the missing-value warning nor the unroutable
// failure — the check must stay quiet when there is nothing to say.
func TestDoctor_QuietOnASaneMaxOutput(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	path := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m", window: 4096, maxOut: "1024",
	})

	run := runDoctorT(t, doctorFlagsFor(path))
	if strings.Contains(run.text(), "(not set)") || strings.Contains(run.text(), "never selected") {
		t.Errorf("a valid ceiling was reported as a problem\n%s", run.text())
	}
}

// The Models table must show the sizing it resolved. Without it, "what ceiling
// am I actually advertising" is only answerable by reading the YAML.
func TestDoctor_ReportsResolvedSizing(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	path := writeDoctorConfig(t, doctorFixture{
		backend: f.URL(), model: "org/m", window: 4096, maxOut: "1024",
	})

	run := runDoctorT(t, doctorFlagsFor(path))
	// Diagnose the skip explicitly. checkModelCapabilities drops a model whose
	// active probe never produced a verdict (a timeout under load will do it),
	// and then NO per-model row is emitted — so a bare "does not mention
	// 'context window'" would send the reader looking for a sizing bug that
	// isn't there.
	if !strings.Contains(run.text(), "org/m") {
		t.Fatalf("the model was not probed at all, so no capability rows exist — "+
			"this is a probe failure, not a sizing one\n--- output ---\n%s", run.text())
	}
	run.mustContain(t, "context window", "4096")
}

// A model may legitimately declare an output cap and NO context_window (opting
// out of input-ceiling enforcement while still pinning the cap). The node then
// advertises the DISCOVERED window alongside the declared cap, so the unroutable
// pairing can be assembled from the two halves — and checking only the
// configured window missed it entirely, while printing the discovered number on
// the line above.
func TestDoctor_FailsOnUnroutableCapAgainstADiscoveredWindow(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096) // backend advertises max_model_len 4096
	noWindow := `server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  models:
    "org/m":
      source: "hf:org/m"
      pricing: {input_rate: 0.5, output_rate: 1.5}
      context:
        max_output_tokens: 8192
llm:
  provider: openai_passthrough
  openai:
    base_url: ` + f.URL() + "\n"
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(noWindow), 0o600); err != nil {
		t.Fatal(err)
	}

	run := runDoctorT(t, doctorFlagsFor(path))
	if run.err != nil {
		t.Fatalf("doctor errored: %v", run.err)
	}
	if run.code != 1 {
		t.Errorf("exit code = %d, want 1 — 8192 >= the discovered 4096 window is unroutable", run.code)
	}
	run.mustContain(t, "context.max_output_tokens", "never selected", "discovered")
}

// The suggestion must be the number THIS model lands on, not the ceiling
// constant: on a 4096 window the derived cap is 1024, and offering 32768 there
// reads as "no effective cap, ignore this" — the opposite of the decision the
// check exists to prompt.
func TestDoctor_MissingCeilingSuggestsTheDerivedValue(t *testing.T) {
	f := newFakeLLM(t, "org/m", 4096)
	path := writeDoctorConfig(t, doctorFixture{backend: f.URL(), model: "org/m", window: 4096})

	run := runDoctorT(t, doctorFlagsFor(path))
	run.mustContain(t, "org/m → 1024")
	if strings.Contains(run.text(), "→ 32768") {
		t.Errorf("suggested the ceiling constant rather than this model's derived cap\n%s", run.text())
	}
}

// A missing ceiling is the common state, so a per-model row repeats the same
// ~450-character explanation once per catalog entry and buries the findings
// that are specific to one model. One collapsed row carries every id and its
// suggestion; the reasoning is stated once.
func TestDoctor_MissingCeilingsCollapseToOneRow(t *testing.T) {
	f := newFakeLLM(t, "org/a", 4096)
	f.extraModels = []string{"org/b", "org/c"}

	var b strings.Builder
	b.WriteString(`server:
  listen: "127.0.0.1:0"
algod:
  network: testnet
zs:
  operator_id: 7
  node_id: 1
  models:
`)
	for _, id := range []string{"org/a", "org/b", "org/c"} {
		fmt.Fprintf(&b, "    %q:\n      source: \"hf:%s\"\n      pricing: {input_rate: 0.5, output_rate: 1.5}\n", id, id)
	}
	fmt.Fprintf(&b, "llm:\n  provider: openai_passthrough\n  openai:\n    base_url: %s\n", f.URL())
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	run := runDoctorT(t, doctorFlagsFor(path))
	if got := strings.Count(run.text(), "(not set) on"); got != 1 {
		t.Errorf("missing-ceiling rows = %d, want exactly 1 collapsed row\n%s", got, run.text())
	}
	run.mustContain(t, "(not set) on 3 model(s)", "org/a", "org/b", "org/c")
	// The long explanation appears once, not once per model.
	if got := strings.Count(run.text(), "reaches the backend, and 400s"); got != 1 {
		t.Errorf("explanation repeated %d times, want 1", got)
	}
}

// truePtr is the accepted-at-least-one-tier signal these unit cases need; the
// probe package keeps its own equivalent unexported.
func truePtr() *bool  { b := true; return &b }
func falsePtr() *bool { b := false; return &b }

// --- allowed_efforts: rejected vs never asked ------------------------------

// The effort ladder is bounded by the model card, so a config tier missing from
// the probe's accepted list splits in two and only one half is a rejection.
//
// This matters because the FAIL is a real instruction — "trim this or your
// clients get a 400" — and it must not be issued about a request that was never
// sent. An operator whose config predates the bounded ladder carries exactly
// this shape: xAI answers 2xx to reasoning_effort minimal and xhigh on
// grok-4.5, the old wizard wrote them in, and the card documents neither. The
// backend does not reject them; nothing here knows what it does with them.
func TestDoctor_UnprobedEffortIsNotARejection(t *testing.T) {
	m := &probe.Model{
		ID:                      "grok-4.5",
		CatalogID:               "xai/grok-4.5",
		ReasoningEffortAccepted: truePtr(),
		Reasoning:               &probe.Reasoning{Supported: true, AllowedEfforts: []string{"low", "medium", "high"}},
	}
	c := config.ModelContextConfig{Reasoning: &config.ModelReasoningConfig{
		Supported:      true,
		AllowedEfforts: []string{"minimal", "low", "medium", "high", "xhigh"},
	}}

	var rep doctorReport
	compareReasoning(&rep, "grok-4.5", c, m)

	if len(rep.Mismatches) != 1 {
		t.Fatalf("mismatches = %+v, want exactly one (the undocumented-tier note)", rep.Mismatches)
	}
	got := rep.Mismatches[0]
	if got.Status != statusWarn {
		t.Errorf("status = %v, want warn — the probe never sent these, so nothing observed a rejection", got.Status)
	}
	if !strings.Contains(got.Backend, "minimal") || !strings.Contains(got.Backend, "xhigh") {
		t.Errorf("backend = %q, want it to name both undocumented tiers", got.Backend)
	}
	if strings.Contains(got.Backend, "rejects") {
		t.Errorf("backend = %q — asserts a rejection that never happened", got.Backend)
	}
	if !strings.Contains(got.Hint, "xai/grok-4.5") {
		t.Errorf("hint = %q, want the card named so the operator can check it", got.Hint)
	}
}

// The other half: a tier the probe DID ask about and got a structured 4xx for
// is still a hard failure. Bounding the ladder must not blunt the check.
func TestDoctor_ProbedAndRejectedEffortStillFails(t *testing.T) {
	m := &probe.Model{
		ID:                      "grok-4.3",
		CatalogID:               "xai/grok-4.3",
		ReasoningEffortAccepted: truePtr(),
		EffortsRefused:          []string{"none"},
		Reasoning:               &probe.Reasoning{Supported: true, AllowedEfforts: []string{"low", "medium", "high"}},
	}
	c := config.ModelContextConfig{Reasoning: &config.ModelReasoningConfig{
		Supported:      true,
		AllowedEfforts: []string{"none", "low", "medium", "high"},
	}}

	var rep doctorReport
	compareReasoning(&rep, "grok-4.3", c, m)

	if len(rep.Mismatches) != 1 {
		t.Fatalf("mismatches = %+v, want exactly one", rep.Mismatches)
	}
	got := rep.Mismatches[0]
	if got.Status != statusFail {
		t.Errorf("status = %v, want fail — the backend was asked and refused", got.Status)
	}
	if !strings.Contains(got.Backend, "rejects none") {
		t.Errorf("backend = %q, want it to name the refused tier", got.Backend)
	}
}

// A config that matches the probe exactly says nothing at all — without this,
// both assertions above could be satisfied by a check that always complains.
func TestDoctor_MatchingEffortsAreSilent(t *testing.T) {
	m := &probe.Model{
		ID:                      "grok-4.5",
		ReasoningEffortAccepted: truePtr(),
		Reasoning:               &probe.Reasoning{Supported: true, AllowedEfforts: []string{"low", "medium", "high"}},
	}
	c := config.ModelContextConfig{Reasoning: &config.ModelReasoningConfig{
		Supported:      true,
		AllowedEfforts: []string{"low", "medium", "high"},
	}}

	var rep doctorReport
	compareReasoning(&rep, "grok-4.5", c, m)
	if len(rep.Mismatches) != 0 {
		t.Errorf("mismatches = %+v, want none", rep.Mismatches)
	}
}

// A configured id the backend's list doesn't have is normally a warning, because
// third-party gateways ship incomplete discovery. On Kronk it is a dead model:
// from v1.31.4 it rejects a non-canonical id with a 400, so an operator who
// upgraded Kronk without renaming their keys passes every other check and serves
// nothing. The severity split is the whole point, so both directions are pinned.
func TestDoctor_UnadvertisedModelEscalatesForKronkRename(t *testing.T) {
	tests := []struct {
		name       string
		configured string
		candidates []string
		runtime    probe.Runtime
		wantStatus status
		wantHint   string
	}{
		{
			name: "kronk rename", configured: "Qwen3-8B-Q8_0",
			candidates: []string{"unsloth/Qwen3-8B-Q8_0"},
			runtime:    probe.RuntimeKronk, wantStatus: statusFail,
			wantHint: "unsloth/Qwen3-8B-Q8_0",
		},
		{
			name: "kronk profile rename", configured: "Qwen3-8B-Q8_0/AGENT",
			candidates: []string{"unsloth/Qwen3-8B-Q8_0/AGENT"},
			runtime:    probe.RuntimeKronk, wantStatus: statusFail,
			wantHint: "unsloth/Qwen3-8B-Q8_0/AGENT",
		},
		{
			name: "kronk ambiguous rename", configured: "Qwen3-8B-Q8_0",
			candidates: []string{"bartowski/Qwen3-8B-Q8_0", "unsloth/Qwen3-8B-Q8_0"},
			runtime:    probe.RuntimeKronk, wantStatus: statusFail,
			wantHint: "bartowski/Qwen3-8B-Q8_0, unsloth/Qwen3-8B-Q8_0",
		},
		{
			// A suffix coincidence on a runtime that has no rename semantics is
			// not evidence the id is rejected — vLLM and friends serve whatever
			// id they were pointed at.
			name: "other runtime stays a warning", configured: "Qwen3-8B-Q8_0",
			candidates: []string{"unsloth/Qwen3-8B-Q8_0"},
			runtime:    probe.RuntimeVLLM, wantStatus: statusWarn,
			wantHint: "rename the zs.models key",
		},
		{
			name: "no candidate on kronk stays a warning", configured: "not-installed",
			candidates: nil,
			runtime:    probe.RuntimeKronk, wantStatus: statusWarn,
			wantHint: "incomplete discovery",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var rep doctorReport
			reportUnadvertisedModel(&rep, tc.configured, tc.candidates, tc.runtime)

			if len(rep.Mismatches) != 1 {
				t.Fatalf("mismatches = %+v, want exactly one", rep.Mismatches)
			}
			got := rep.Mismatches[0]
			if got.Status != tc.wantStatus {
				t.Errorf("status = %v, want %v (hint: %q)", got.Status, tc.wantStatus, got.Hint)
			}
			if !strings.Contains(got.Hint, tc.wantHint) {
				t.Errorf("hint = %q, want it to contain %q", got.Hint, tc.wantHint)
			}
			// The candidate has to reach the rendered row, not just the
			// severity: an operator reading "not in /v1/models" learns nothing
			// about what to rename it to.
			if len(tc.candidates) > 0 {
				for _, c := range tc.candidates {
					if !strings.Contains(got.Backend, c) {
						t.Errorf("backend = %q, want it to name %q", got.Backend, c)
					}
				}
			}
		})
	}
}

// The advice for an ignored tool_choice:"required" must state what was probed,
// not the obvious guess. Naming the function is the natural workaround and it is
// NOT universal: Kronk implements the named form as a tools[] filter rather than
// a generation constraint, so it narrows the menu and the model still answers in
// prose — verified live. Recommending it there sends the operator to a second
// silent failure, so an unprobed result must read as unknown, never as working.
func TestDoctor_ForcedToolChoiceAdviceTracksWhatWasProbed(t *testing.T) {
	tests := []struct {
		name    string
		named   *bool
		wantIn  string
		wantOut []string
	}{
		{
			name: "named function works", named: truePtr(),
			wantIn:  "DOES force a call here",
			wantOut: []string{"no working way", "could not be established"},
		},
		{
			name: "named function is ignored too", named: falsePtr(),
			wantIn:  "no working way to force a call",
			wantOut: []string{"DOES force a call", "prefer that form"},
		},
		{
			// Unprobed must never render as the workaround being available.
			name: "unprobed", named: nil,
			wantIn:  "could not be established",
			wantOut: []string{"DOES force a call", "no working way"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := &probe.Model{
				ID:                       "m",
				ToolsAccepted:            truePtr(),
				ForcedToolChoiceAccepted: truePtr(),
				ForcedToolChoice:         falsePtr(),
				NamedToolChoice:          tc.named,
			}
			// tool_use must be declared or compareToolUse returns before any row.
			var rep doctorReport
			compareToolUse(&rep, "m", config.ModelContextConfig{ToolUse: truePtr()}, m, probe.RuntimeKronk)

			var row *mismatch
			for i := range rep.Mismatches {
				if rep.Mismatches[i].Field == `tool_choice:"required"` {
					row = &rep.Mismatches[i]
				}
			}
			if row == nil {
				t.Fatalf("no forced-choice row: %+v", rep.Mismatches)
			}
			if !strings.Contains(row.Hint, tc.wantIn) {
				t.Errorf("hint = %q, want it to contain %q", row.Hint, tc.wantIn)
			}
			for _, bad := range tc.wantOut {
				if strings.Contains(row.Hint, bad) {
					t.Errorf("hint = %q, must not claim %q", row.Hint, bad)
				}
			}
		})
	}
}

// A backend that REJECTS the form outright gets no named-function advice at all:
// nothing was probed, and the rejection row already tells the operator the field
// is refused. Pinned because the advice string is shared and the easy edit is to
// append it to both branches.
func TestDoctor_RejectedForcedChoiceCarriesNoNamedAdvice(t *testing.T) {
	m := &probe.Model{
		ID:                       "m",
		ToolsAccepted:            truePtr(),
		ForcedToolChoiceAccepted: falsePtr(),
		ForcedToolChoice:         falsePtr(),
	}
	var rep doctorReport
	compareToolUse(&rep, "m", config.ModelContextConfig{ToolUse: truePtr()}, m, probe.RuntimeKronk)

	var row *mismatch
	for i := range rep.Mismatches {
		if rep.Mismatches[i].Field == `tool_choice:"required"` {
			row = &rep.Mismatches[i]
		}
	}
	// Assert the row EXISTS before inspecting it: a loop over an empty slice
	// satisfies every "must not contain" below without the code running at all.
	if row == nil {
		t.Fatalf("no forced-choice row: %+v", rep.Mismatches)
	}
	if !strings.Contains(row.Hint, "4xx") {
		t.Errorf("hint = %q, want the rejection wording", row.Hint)
	}
	// The rejection wording mentions a named function legitimately — it says both
	// FORMS get a 4xx. What must not appear is namedToolChoiceAdvice's output,
	// which describes a probe that never ran here.
	for _, bad := range []string{"DOES force a call", "no working way", "could not be established"} {
		if strings.Contains(row.Hint, bad) {
			t.Errorf("hint = %q, must not carry probed named-function advice on a rejection", row.Hint)
		}
	}
}

// prefixedIDCandidates must cut at the FIRST slash. Kronk prepended the org to
// profile ids too, so cutting at the last one finds the plain rename and misses
// the profile rename — the shape an operator is least likely to spot.
func TestPrefixedIDCandidates(t *testing.T) {
	r := &probe.Report{Models: []probe.Model{
		{ID: "unsloth/Qwen3-8B-Q8_0"},
		{ID: "unsloth/Qwen3-8B-Q8_0/AGENT"},
		{ID: "bartowski/Qwen3-8B-Q8_0"},
		{ID: "no-slash-here"},
		// A trailing slash would otherwise index under the empty string, which
		// no configured id can usefully match and which would show up as a
		// candidate for one an operator left blank.
		{ID: "trailing-slash/"},
	}}
	got := prefixedIDCandidates(r)

	if want := []string{"bartowski/Qwen3-8B-Q8_0", "unsloth/Qwen3-8B-Q8_0"}; !slices.Equal(got["Qwen3-8B-Q8_0"], want) {
		t.Errorf("candidates for the bare stem = %v, want %v (sorted, both orgs)", got["Qwen3-8B-Q8_0"], want)
	}
	if want := []string{"unsloth/Qwen3-8B-Q8_0/AGENT"}; !slices.Equal(got["Qwen3-8B-Q8_0/AGENT"], want) {
		t.Errorf("candidates for the profile stem = %v, want %v", got["Qwen3-8B-Q8_0/AGENT"], want)
	}
	// An id with no prefix to strip contributes nothing, or every single-segment
	// backend id would look like a rename target for itself. Nor does one whose
	// remainder is empty.
	if len(got) != 2 {
		t.Errorf("index = %v, want only the two strippable ids", got)
	}
	if _, ok := got[""]; ok {
		t.Errorf(`index has an "" key: %v`, got)
	}
}

// The escalation has to survive the call site, not just the helper: the previous
// code inlined this row inside compareConfigToBackend, so a version that never
// consults the index would leave every unit test above green.
func TestDoctor_CompareConfigToBackend_WiresTheRenameEscalation(t *testing.T) {
	cfg := &config.Config{}
	cfg.Zs.Models = map[string]config.ModelConfig{"Qwen3-8B-Q8_0": {}}
	r := &probe.Report{
		Runtime: probe.RuntimeKronk,
		Models:  []probe.Model{{ID: "unsloth/Qwen3-8B-Q8_0"}},
	}

	var rep doctorReport
	compareConfigToBackend(&rep, cfg, r)

	var found *mismatch
	for i := range rep.Mismatches {
		if rep.Mismatches[i].Field == "model advertised by backend" {
			found = &rep.Mismatches[i]
		}
	}
	if found == nil {
		t.Fatalf("no advertised-model row: %+v", rep.Mismatches)
	}
	if found.Status != statusFail {
		t.Errorf("status = %v, want fail", found.Status)
	}
	if !strings.Contains(found.Backend, "unsloth/Qwen3-8B-Q8_0") {
		t.Errorf("backend = %q, want the canonical id", found.Backend)
	}
}

// The routing floor is a WARN, never a FAIL: the daemon boots below it (only
// the 1 ALGO total floor stops it), and doctor must not fail where the daemon
// starts.
func TestDoctor_RoutingFloorWarnsNeverFails(t *testing.T) {
	for _, tc := range []struct {
		spendable uint64
		want      status
	}{
		{0, statusWarn},
		{4_999_999, statusWarn},
		{5_000_000, statusOK},
		{50_000_000, statusOK},
	} {
		var rep doctorReport
		checkRoutingFloor(&rep, tc.spendable)
		row := rep.at(secChain).Checks
		if len(row) != 1 || row[0].Status != tc.want {
			t.Errorf("spendable %d: rows %+v, want one %s row", tc.spendable, row, tc.want)
		}
	}
}

const testSigner = "7777777777777777777777777777777777777777777777777774MSJUVU"

// signerAlgod fakes algod's account read for testSigner with the given total
// and min-balance, and 404s everything else (so the escrow config read fails
// fast and the USDC row is skipped).
func signerAlgod(t *testing.T, amount, minBalance uint64) (algod.Client, preflight.Identity) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/accounts/") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"address":%q,"amount":%d,"min-balance":%d,"round":1,"status":"Offline"}`, testSigner, amount, minBalance)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	ac, err := algod.NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	return ac, preflight.Identity{
		Operator: &escrow.OperatorRecord{OwnerAddr: testSigner},
		Node:     &escrow.NodeRecord{SigningAddr: testSigner},
	}
}

func chainStatusOf(rep *doctorReport, prefix string) (status, bool) {
	for _, c := range rep.at(secChain).Checks {
		if strings.HasPrefix(c.Label, prefix) {
			return c.Status, true
		}
	}
	return "", false
}

// checkChainBalances must read SPENDABLE for the routing row and TOTAL for the
// boot floor, from the same algod read. The signer holds 5.05 ALGO total but
// only 4.95 spendable: a total-based routing row would wrongly pass. A relay
// skips the routing row entirely.
func TestDoctor_ChainBalancesWiresTheRoutingFloor(t *testing.T) {
	ac, id := signerAlgod(t, 5_050_000, 100_000)

	cfg := &config.Config{}
	cfg.Zs.EscrowAppID = 1
	var rep doctorReport
	checkChainBalances(t.Context(), &rep, cfg, ac, id)
	if st, ok := chainStatusOf(&rep, "signer holds at least 1 ALGO"); !ok || st != statusOK {
		t.Errorf("boot-floor row = %q (present %v), want ok", st, ok)
	}
	if st, ok := chainStatusOf(&rep, "signer has at least 5 ALGO spendable"); !ok || st != statusWarn {
		t.Errorf("routing-floor row = %q (present %v), want warn", st, ok)
	}

	cfg.Zs.RelayOnly = true
	var relay doctorReport
	checkChainBalances(t.Context(), &relay, cfg, ac, id)
	if _, ok := chainStatusOf(&relay, "signer has at least 5 ALGO spendable"); ok {
		t.Error("relay-only node got a routing-floor row; a relay is never a routing target")
	}
}

// The boot-floor row must stay on the TOTAL, because that is what the daemon's
// precheck reads: 1.05 ALGO total / 0.95 spendable starts the daemon, so doctor
// must not FAIL it. A spendable-based row would.
func TestDoctor_BootFloorRowReadsTheTotal(t *testing.T) {
	ac, id := signerAlgod(t, 1_050_000, 100_000)
	cfg := &config.Config{}
	cfg.Zs.EscrowAppID = 1
	var rep doctorReport
	checkChainBalances(t.Context(), &rep, cfg, ac, id)
	if st, ok := chainStatusOf(&rep, "signer holds at least 1 ALGO"); !ok || st != statusOK {
		t.Errorf("boot-floor row = %q (present %v), want ok — the daemon starts at 1.05 ALGO total", st, ok)
	}
}

// The init wizard's balance note follows the same split: the 1 ALGO floor is on
// the total, the routing note on spendable, and a relay gets no routing note.
func TestInit_CheckAccountsBalanceNotes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		amount      uint64
		relayOnly   bool
		wantBoot    bool
		wantRouting bool
	}{
		{"above both floors", 5_200_000, false, false, false},
		{"under the routing floor on spendable only", 5_050_000, false, false, true},
		{"relay under the routing floor gets no note", 5_050_000, true, false, false},
		{"boot floor reads the total", 1_050_000, false, false, true},
		{"under the boot floor", 900_000, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac, id := signerAlgod(t, tc.amount, 100_000)
			plan := &configPlan{RelayOnly: tc.relayOnly, EscrowAppID: 1}
			var out bytes.Buffer
			checkAccounts(t.Context(), newPrompter(strings.NewReader(""), &out, true, true), plan, ac, id)
			notes := strings.Join(plan.Notes, "\n")
			if got := strings.Contains(notes, "refuses to start below it"); got != tc.wantBoot {
				t.Errorf("boot-floor note = %v, want %v; notes: %q", got, tc.wantBoot, notes)
			}
			if got := strings.Contains(notes, "less than 5 ALGO spendable"); got != tc.wantRouting {
				t.Errorf("routing-floor note = %v, want %v; notes: %q", got, tc.wantRouting, notes)
			}
		})
	}
}
