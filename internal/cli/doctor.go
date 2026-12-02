/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
)

// doctorFlags is the parsed `zs-node doctor` invocation.
type doctorFlags struct {
	configPath string
	baseURL    string
	models     string
	probeMode  string
	noChain    bool
	noAB       bool
	abModel    string
	trace      string
	jsonOut    bool
	offline    bool
	assumeYes  bool
	strict     bool
	timeout    time.Duration
}

// doctorTimeout bounds the whole exam. Generous — a cold model load on a local
// runtime can take a while, and the probe's per-request timeout already keeps
// any single call bounded — but finite, so a blackholed backend can't hang a
// terminal indefinitely.
const doctorTimeout = 3 * time.Minute

// RunDoctor dispatches `zs-node doctor`, returning a process exit code.
//
// Exit codes:
//
//	0  every check passed (warnings allowed, unless --strict)
//	1  at least one check FAILED
//	2  usage error, or the config could not be loaded
//
// Note this deliberately DIVERGES from `zs-proxy doctor`, which always exits 0.
// A node's exam is something operators run in a post-upgrade script and in CI,
// so it has to be actionable from a shell. Don't "align" it back.
func RunDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var f doctorFlags
	fs.StringVar(&f.configPath, "config", defaultConfigPath(), "config to examine")
	fs.StringVar(&f.baseURL, "base-url", "", "probe this backend instead of llm.openai.base_url")
	fs.StringVar(&f.models, "models", "", "comma-separated model ids to probe (default: the configured chat models)")
	fs.StringVar(&f.probeMode, "probe", string(probe.ModeFull), "interrogation depth: full | passive | none")
	fs.BoolVar(&f.noChain, "no-chain", false, "skip the on-chain operator/node and keystore checks")
	fs.BoolVar(&f.noAB, "no-ab", false, "skip the translate_responses_to_chat comparison")
	fs.StringVar(&f.abModel, "ab-model", "", "model to run the translate_responses_to_chat comparison against")
	fs.StringVar(&f.trace, "trace", "", `write every probe HTTP exchange as JSONL ("-" for stdout)`)
	fs.BoolVar(&f.jsonOut, "json", false, "emit the whole result as one JSON object")
	fs.BoolVar(&f.offline, "offline", false, "skip the models.dev catalog lookup")
	fs.BoolVar(&f.assumeYes, "yes", false, "run the full probe against a metered backend without asking")
	fs.BoolVar(&f.strict, "strict", false, "treat warnings as failures for the exit code")
	fs.DurationVar(&f.timeout, "timeout", doctorTimeout, "overall time budget")
	fs.Usage = func() { printDoctorUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "doctor takes no positional arguments (got %q)\n\n", fs.Arg(0))
		printDoctorUsage(os.Stderr)
		return 2
	}

	code, err := runDoctor(context.Background(), f, os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\ndoctor failed: %v\n", err)
		return code
	}
	return code
}

func printDoctorUsage(w io.Writer) {
	fmt.Fprintln(w, `doctor: check an existing config against the live backend and the chain.

Usage:
  zs-node doctor [--config=PATH] [flags]

Runs the same interrogation `+"`zs-node init`"+` uses, but against the config you
already have — so you can re-verify after a backend upgrade without
regenerating the file. Three sections, and a fourth with an attested upstream:

  Config    loads it with the daemon's own loader, then checks the things that
            fail at startup: the upstream API key, the base_url shape, the
            provenance gate, pricing, and any NODE_* env var that overrides
            the file at runtime.
  Backend   fingerprints the backend, probes the endpoint matrix (including
            whether streaming reports usage, which the node's startup gate
            hard-requires), and probes each configured model for tool calling
            and reasoning. Then it compares what your config DECLARES against
            what the backend actually does — a model advertised as
            context.tool_use: true whose backend rejects tools[] is a failure.
            It also sends the node's startup /v1/responses check, which
            costs no tokens, so --probe=passive sends it too.
  Upstream attestation
            with tee.upstream_attestation set, runs the node's own boot
            appraisal of the upstream's enclave, and fails where boot refuses.
  Chain     operator and node records, keystore signing key, signer ALGO
            float, owner USDC opt-in, and the listen port. On Solana: the
            program's accounts, the RPC's cluster, the signer's SOL, and the
            owner's USDC account.

Flags:
  --config=PATH     config to examine. Default $NODE_CONFIG, else ./config.yaml
  --base-url=URL    probe this backend instead of llm.openai.base_url, to test
                    an upgrade before you edit the config
  --models=a,b,c    restrict the live probe to these ids
  --probe=MODE      full (default) | passive | none. passive skips the
                    inference requests, not the exam: sizing, capacity, and
                    every other comparison the backend's own metadata can
                    answer still run, and can still exit 1
  --no-chain        skip the on-chain and keystore section
  --no-ab           skip the translate_responses_to_chat comparison
  --ab-model=ID     model the comparison runs against (default: the first
                    configured model that accepts tools)
  --trace=PATH      write every probe HTTP exchange as JSONL ("-" for stdout)
  --json            emit the whole result as one JSON object
  --offline         skip the models.dev catalog lookup
  --yes             run the full probe against a metered backend without asking
  --strict          treat warnings as failures for the exit code
  --timeout=DUR     overall time budget (default 3m)

translate_responses_to_chat:
  The comparison runs the SAME two-turn tool conversation twice — once against
  native POST /v1/responses, once through the node's own responses-to-chat
  translator — and tells you which setting this deployment should use. Turn 2
  resubmits the tool result, which is where a strict upstream rejects the
  translated message shape. It costs up to 6 small requests and needs a
  tool-capable model.

--trace:
  One JSON object per line: the step, the model, the method and URL, the
  status, the latency, and the FULL request and response bodies (SSE framing
  intact). Credentials are redacted. Everything the probe sends is synthetic —
  a fixed "hi" prompt, a synthetic tool schema, a 32x32 test image — so the
  file carries no prompts or completions from your users. It does carry your
  backend URL and the upstream's error text; it is written 0600, and worth
  reading before you paste it anywhere.

Exit codes:
  0  every check passed (warnings allowed)
  1  at least one check failed
  2  usage error, or the config could not be loaded

Examples:
  zs-node doctor
  zs-node doctor --models=glm-4.6 --trace=/tmp/doctor.jsonl
  zs-node doctor --base-url=http://127.0.0.1:8000/v1 --no-chain
  zs-node doctor --json | jq .mismatches

Nothing here submits a transaction or writes to your config.`)
}

// runDoctor is the testable body: everything flows through the passed streams.
func runDoctor(ctx context.Context, f doctorFlags, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	mode, err := probe.ParseMode(f.probeMode)
	if err != nil {
		return 2, err
	}
	// Two machine-readable formats cannot share stdout. Rather than silently
	// interleave JSONL into a JSON document, refuse.
	if f.trace == "-" && f.jsonOut {
		return 2, fmt.Errorf("--trace=- and --json both write to stdout; send the trace to a file instead")
	}

	// Human output moves off stdout whenever a machine format owns it, the same
	// rule `init` applies for --config=-.
	out := stdout
	if f.trace == "-" || f.jsonOut {
		out = stderr
	}

	tracer, err := openTracer(f.trace, stdout)
	if err != nil {
		return 2, err
	}
	defer tracer.Close()

	// The upstream appraisal gets boot's own budget, fresh, as boot gives it:
	// under what the backend probe left of --timeout, a slow probe would turn
	// a boot that passes into a FAIL row.
	appraisalCtx := ctx
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()

	// The config load is the one hard stop: every later section reads from it.
	// loadEffectiveConfig, not loadConfig — the exam has to see the same
	// resolved config the daemon would, API key included.
	cfg, err := loadEffectiveConfig(f.configPath, defaultAPIKeyEnv, imageAPIKeyEnv)
	if err != nil {
		return 2, fmt.Errorf("load %s: %w", f.configPath, err)
	}

	rep := &doctorReport{ConfigPath: f.configPath}
	checkConfig(rep, cfg, f)
	checkBackend(ctx, rep, cfg, f, mode, tracer, newPrompter(stdin, out, false, f.assumeYes), nil)
	checkUpstreamAttestation(appraisalCtx, rep, cfg)
	if !f.noChain {
		checkChain(ctx, rep, cfg)
		// A node serving rails.solana boots that rail's chain too, and
		// refuses to start without it, so its checks are the daemon's.
		if sol := cfg.SolanaRail(); sol != nil {
			checkSolanaChain(ctx, rep, sol)
		}
	}

	if f.jsonOut {
		return rep.exitCode(f.strict), writeDoctorJSON(stdout, rep, f.strict)
	}
	rep.render(out)
	return rep.exitCode(f.strict), nil
}

// openTracer resolves --trace into a Tracer. "" disables capture entirely (a
// nil *Tracer, which every probe call is written to tolerate).
func openTracer(path string, stdout io.Writer) (*probe.Tracer, error) {
	switch path {
	case "":
		return nil, nil
	case "-":
		// stdout belongs to the caller — hand NewTracer no closer so Close
		// flushes without closing it.
		return probe.NewTracer(stdout, nil), nil
	default:
		// 0600: no prompts or completions by construction, but the file names
		// the operator's backend and quotes upstream error text (which not
		// infrequently carries an upstream request id).
		fh, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open trace %s: %w", path, err)
		}
		return probe.NewTracer(fh, fh), nil
	}
}

// --- the check ledger ------------------------------------------------------

// status is one check's outcome. Warnings do not fail the run by default: a
// node with an under-advertised capability is serving correctly, just not
// optimally, and an exam that exits non-zero for that is one operators stop
// running. --strict promotes them for CI.
type status string

const (
	statusOK   status = "ok"
	statusWarn status = "warn"
	statusFail status = "fail"
)

// check is one line of the exam.
//
// Model names the model a row is ABOUT, empty for the rows that are about the
// deployment as a whole. It exists because grouping used to be faked twice
// over: a synthetic `{Label: m.ID, Status: statusOK}` header row per model, and
// two-space-prefixed labels on its children. The header asserted `ok`
// unconditionally, so the table could print `ok  glm-4.6` directly above
// `warn  tool calls emitted`, and a `--json` consumer — a documented scripting
// surface — could attribute a row to a model only by stripping leading spaces
// and trusting array order. mismatch has carried a Model field all along and
// render already grouped on it; this is the same field on the other table.
type check struct {
	Model  string `json:"model,omitempty"`
	Label  string `json:"label"`
	Status status `json:"status"`
	Detail string `json:"detail,omitempty"`
	Hint   string `json:"hint,omitempty"`
}

// section groups related checks under a heading.
type section struct {
	Name    string  `json:"name"`
	Checks  []check `json:"checks,omitempty"`
	Skipped string  `json:"skipped,omitempty"`
}

// mismatch is a disagreement between what the config DECLARES and what the
// backend does. These are the headline output: everything else the exam prints
// is also visible in the daemon's logs eventually, but a config that advertises
// a capability the backend refuses produces client-visible failures the
// operator never sees.
type mismatch struct {
	Model   string `json:"model,omitempty"`
	Field   string `json:"field"`
	Config  string `json:"config"`
	Backend string `json:"backend"`
	Status  status `json:"status"`
	Hint    string `json:"hint,omitempty"`
}

type doctorReport struct {
	ConfigPath string     `json:"config_path"`
	Sections   []section  `json:"sections"`
	Mismatches []mismatch `json:"mismatches,omitempty"`
	// Report is the raw interrogation result, so --json supersedes
	// `init --report` for anyone scripting against the exam.
	Report    *probe.Report                  `json:"report,omitempty"`
	Responses *probe.ResponsesPathComparison `json:"responses_paths,omitempty"`
	// Routes is the per-model /v1/responses check over the node's boot set,
	// nil when it did not run.
	Routes     *probe.RouteCheck `json:"responses_routes,omitempty"`
	ExitCode   int               `json:"exit_code"`
	sectionIdx map[string]int
}

// at returns the named section, creating it in order on first use.
func (r *doctorReport) at(name string) *section {
	if r.sectionIdx == nil {
		r.sectionIdx = map[string]int{}
	}
	if i, ok := r.sectionIdx[name]; ok {
		return &r.Sections[i]
	}
	r.Sections = append(r.Sections, section{Name: name})
	r.sectionIdx[name] = len(r.Sections) - 1
	return &r.Sections[len(r.Sections)-1]
}

// The report's own four recorders are the model-less case of the per-model
// ones, so they delegate rather than repeat the construction. Writing the
// `check` literal twice is how the detail separator, the status, and the field
// set get to disagree between a deployment-level row and a per-model one — and
// with every mc.* call site passing at most ONE detail fragment today, the
// separator in a second copy would never be exercised by anything.
func (r *doctorReport) ok(sec, label string, detail ...string) {
	r.forModel(sec, "").ok(label, detail...)
}

func (r *doctorReport) warn(sec, label, hint string, detail ...string) {
	r.forModel(sec, "").warn(label, hint, detail...)
}

func (r *doctorReport) fail(sec, label, hint string, detail ...string) {
	r.forModel(sec, "").fail(label, hint, detail...)
}

// verdict records a check whose status was computed, so callers don't branch.
func (r *doctorReport) verdict(sec, label string, okay bool, hint string, detail ...string) {
	r.forModel(sec, "").verdict(label, okay, hint, detail...)
}

func (r *doctorReport) add(sec string, c check) { s := r.at(sec); s.Checks = append(s.Checks, c) }

// modelChecks is the four recorders bound to one model, so a per-model row
// carries its model in a field instead of in the whitespace of its label.
// Callers hold one per model and the grouping falls out of the data.
//
// This is the ONLY implementation — doctorReport's same-named methods are this
// one with an empty model, which is exactly what a deployment-level row is.
type modelChecks struct {
	rep   *doctorReport
	sec   string
	model string
}

// forModel returns a recorder for rows about one model. Rows land in the
// section in call order, which is what render's grouping relies on.
func (r *doctorReport) forModel(sec, model string) modelChecks {
	return modelChecks{rep: r, sec: sec, model: model}
}

func (m modelChecks) ok(label string, detail ...string) {
	m.record(label, statusOK, "", detail)
}

func (m modelChecks) warn(label, hint string, detail ...string) {
	m.record(label, statusWarn, hint, detail)
}

func (m modelChecks) fail(label, hint string, detail ...string) {
	m.record(label, statusFail, hint, detail)
}

func (m modelChecks) verdict(label string, okay bool, hint string, detail ...string) {
	if okay {
		m.ok(label, detail...)
		return
	}
	m.fail(label, hint, detail...)
}

func (m modelChecks) record(label string, st status, hint string, detail []string) {
	m.rep.add(m.sec, check{
		Model:  m.model,
		Label:  label,
		Status: st,
		Detail: strings.Join(detail, " "),
		Hint:   hint,
	})
}

func (r *doctorReport) skip(sec, why string) { r.at(sec).Skipped = why }

func (r *doctorReport) mismatch(m mismatch) { r.Mismatches = append(r.Mismatches, m) }

// exitCode collapses the ledger. A fail anywhere is 1; with --strict a warning
// is too.
func (r *doctorReport) exitCode(strict bool) int {
	worst := 0
	tally := func(s status) {
		if s == statusFail || (strict && s == statusWarn) {
			worst = 1
		}
	}
	for _, sec := range r.Sections {
		for _, c := range sec.Checks {
			tally(c.Status)
		}
	}
	for _, m := range r.Mismatches {
		tally(m.Status)
	}
	r.ExitCode = worst
	return worst
}

// --- rendering -------------------------------------------------------------

func (s status) glyph() string {
	switch s {
	case statusOK:
		return "ok  "
	case statusWarn:
		return "warn"
	default:
		return "FAIL"
	}
}

func (r *doctorReport) render(w io.Writer) {
	for _, sec := range r.Sections {
		fmt.Fprintf(w, "\n%s\n", sec.Name)
		if sec.Skipped != "" {
			fmt.Fprintf(w, "  skipped — %s\n", sec.Skipped)
			// A skipped section can still carry rows: the ZDR coverage check is
			// deferred into the Backend section precisely because it needs no
			// backend, so an image-only node skips the section and lands a FAIL
			// in it. `continue`ing past them printed "skipped", then "1 failed"
			// and exit 1 with no failing row anywhere on screen — while
			// exitCode and the JSON output both counted it.
			if len(sec.Checks) == 0 {
				continue
			}
		}
		// Same model-header loop the mismatch table below uses, reading the
		// Model field rather than a prefix baked into the label. Rows about the
		// deployment as a whole (Model "") keep their original indent, so every
		// section except Models renders byte-identically.
		model := ""
		for _, c := range sec.Checks {
			if c.Model != model {
				model = c.Model
				if model != "" {
					fmt.Fprintf(w, "  %s\n", model)
				}
			}
			indent := "  "
			if c.Model != "" {
				indent = "    "
			}
			fmt.Fprintf(w, "%s%s  %s", indent, c.Status.glyph(), c.Label)
			if c.Detail != "" {
				fmt.Fprintf(w, "   %s", c.Detail)
			}
			fmt.Fprintln(w)
			if c.Hint != "" && c.Status != statusOK {
				fmt.Fprintf(w, "%s        %s\n", indent, c.Hint)
			}
		}
	}

	if len(r.Mismatches) > 0 {
		fmt.Fprintf(w, "\nConfig vs backend\n")
		model := ""
		for _, m := range r.Mismatches {
			if m.Model != model {
				model = m.Model
				if model != "" {
					fmt.Fprintf(w, "  %s\n", model)
				}
			}
			fmt.Fprintf(w, "  %s  %-32s config %-24s backend %s\n",
				m.Status.glyph(), m.Field, m.Config, m.Backend)
			if m.Hint != "" {
				fmt.Fprintf(w, "          %s\n", m.Hint)
			}
		}
	}

	fails, warns := r.tally()
	fmt.Fprintln(w)
	switch {
	case fails > 0:
		fmt.Fprintf(w, "%d failed, %d warning(s).\n", fails, warns)
	case warns > 0:
		fmt.Fprintf(w, "No failures, %d warning(s).\n", warns)
	default:
		fmt.Fprintln(w, "All checks passed.")
	}
}

func (r *doctorReport) tally() (fails, warns int) {
	count := func(s status) {
		switch s {
		case statusFail:
			fails++
		case statusWarn:
			warns++
		}
	}
	for _, sec := range r.Sections {
		for _, c := range sec.Checks {
			count(c.Status)
		}
	}
	for _, m := range r.Mismatches {
		count(m.Status)
	}
	return fails, warns
}

func writeDoctorJSON(w io.Writer, rep *doctorReport, strict bool) error {
	rep.exitCode(strict)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return fmt.Errorf("write JSON: %w", err)
	}
	return nil
}

// yesNo renders a bool the way the exam's detail column does.
func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// describeBool renders a *bool where nil means "not established".
func describeBool(b *bool) string {
	if b == nil {
		return "unknown"
	}
	return yesNo(*b)
}

// configuredChatModels returns the config's chat model ids (image-route models
// excluded — they're served by the image backend and have no chat surface to
// probe), sorted for stable output.
func configuredChatModels(cfg *config.Config) []string {
	var out []string
	for id := range cfg.Zs.Models {
		if cfg.Zs.IsImageModel(id) {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
