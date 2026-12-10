/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/selection"
	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
)

// initFlags is the parsed `zs-node init` invocation.
type initFlags struct {
	out            string
	from           string
	baseURL        string
	apiKeyEnv      string
	probeMode      string
	models         string
	imageModels    string
	offline        bool
	noChain        bool
	report         string
	trace          string
	nonInteractive bool
	assumeYes      bool
	dryRun         bool
	relayOnly      bool
	network        string
	operatorID     int64
	nodeID         int64
	margin         float64
	tee            string
}

// The --tee lookups, variables so a test can run runInit's --tee path without
// the network.
var (
	tinfoilMapFetcher     routerMapFetcher     = fetchTinfoilRouterMap
	tinfoilEnclaveFetcher enclaveConfigFetcher = fetchTinfoilEnclaveConfig
)

// defaultAPIKeyEnv is the variable the node itself reads for the upstream
// key. The wizard uses the same one so a working `init` implies a working
// daemon environment.
const defaultAPIKeyEnv = "NODE_LLM_OPENAI_API_KEY"

// imageAPIKeyEnv is the variable the node reads for the openai_passthrough
// image backend's upstream key (image_llm.openai.api_key is never in YAML).
const imageAPIKeyEnv = "NODE_IMAGE_LLM_OPENAI_API_KEY"

// defaultSSEKeepalive mirrors the daemon's server.sse_keepalive_interval default
// (config.go). The wizard writes the field only when a --from value differs from
// this, so a fresh config never carries the default.
const defaultSSEKeepalive = 15 * time.Second

// writesForDstack reports whether the config is for a dstack CVM, whose
// gateway URL names the port in its host: --tee wrote the tee block, or a
// --from config's dstack-tdx block is carried into it.
func writesForDstack(teeFlag string, carriesTEE bool, prior *config.Config) bool {
	return teeFlag != "" || (carriesTEE && prior != nil && prior.TEE.Mode == config.TEEModeDstackTDX)
}

// defaultDrain is the loader's server.drain_grace, drain_timeout and
// shutdown_timeout, which a carried config leaves unwritten.
var defaultDrain = [3]time.Duration{20 * time.Second, 5 * time.Minute, 30 * time.Second}

// RunInit dispatches `zs-node init`, returning a process exit code.
//
// Exit codes:
//
//	0  a config was produced (written, or printed under --dry-run)
//	1  the interrogation or the render failed
//	2  usage error
func RunInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var f initFlags
	fs.StringVar(&f.out, "config", defaultConfigPath(), `write the config here ("-" prints to stdout)`)
	fs.StringVar(&f.from, "from", "", "existing config.yaml whose values seed every default")
	fs.StringVar(&f.baseURL, "base-url", "", "OpenAI-compatible backend to interrogate")
	fs.StringVar(&f.apiKeyEnv, "api-key-env", defaultAPIKeyEnv, "env var holding the upstream API key")
	fs.StringVar(&f.probeMode, "probe", string(probe.ModeFull), "interrogation depth: full | passive | none")
	fs.StringVar(&f.models, "models", "", "comma-separated model ids to probe and serve (default: all discovered)")
	fs.StringVar(&f.imageModels, "image-models", "", "comma-separated image model ids to serve (default: all discovered)")
	fs.BoolVar(&f.offline, "offline", false, "skip the models.dev catalog and HuggingFace lookups")
	fs.BoolVar(&f.noChain, "no-chain", false, "skip the on-chain operator/node and keystore preflight")
	fs.StringVar(&f.report, "report", "", `write the interrogation report as JSON ("-" for stdout)`)
	fs.StringVar(&f.trace, "trace", "", `write every probe HTTP exchange as JSONL ("-" for stdout)`)
	fs.BoolVar(&f.nonInteractive, "non-interactive", false, "never prompt; take defaults and flags only")
	fs.BoolVar(&f.assumeYes, "yes", false, "skip confirmations (probe cost, overwrite)")
	fs.BoolVar(&f.dryRun, "dry-run", false, "interrogate and render, but write nothing")
	fs.BoolVar(&f.relayOnly, "relay-only", false, "generate a transport-privacy relay config (no inference backend)")
	fs.StringVar(&f.network, "network", "", "localnet | testnet | mainnet (Algorand) or solana-localnet | solana-devnet")
	fs.Int64Var(&f.operatorID, "operator-id", -1, "on-chain operator id (-1 = ask)")
	fs.Int64Var(&f.nodeID, "node-id", -1, "on-chain node id for this endpoint (-1 = ask)")
	fs.Float64Var(&f.margin, "margin", -1, "percent to add to upstream list prices (-1 = ask)")
	fs.StringVar(&f.tee, "tee", "", "write confidential mode for this platform: dstack-tdx (Phala)")
	fs.Usage = func() { printInitUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "init takes no positional arguments (got %q)\n\n", fs.Arg(0))
		printInitUsage(os.Stderr)
		return 2
	}

	if err := runInit(context.Background(), f, os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "\ninit failed: %v\n", err)
		return 1
	}
	return 0
}

func printInitUsage(w io.Writer) {
	fmt.Fprintln(w, `init: interrogate an LLM backend and generate a validated config.yaml.

Usage:
  zs-node init [--base-url=URL] [--config=PATH] [flags]

The wizard points at an OpenAI-compatible backend, works out what it is
(vLLM, SGLang, llama.cpp, LM Studio, Ollama, or a hosted gateway), finds its
real API root, discovers which endpoints it implements, probes each model for
tool use / reasoning / vision / image caps / cached-token reporting, looks up
list pricing and limits in the models.dev catalog, checks the on-chain
operator and node records, and writes a config.yaml that is proven to load.

Flags:
  --config=PATH        write the config here ("-" for stdout). Default $NODE_CONFIG, else ./config.yaml
  --from=PATH          re-interrogate against an existing config; its values seed every default
  --base-url=URL       the backend's OpenAI API ROOT (include /v1). Asked for when omitted
  --api-key-env=NAME   env var holding the upstream key (default NODE_LLM_OPENAI_API_KEY).
                       The key is used to probe and is NEVER written to the config
  --probe=MODE         full (default) | passive | none
  --models=a,b,c       restrict probing and the generated catalog to these ids
  --network=NAME       the chain the node settles on: localnet | testnet | mainnet
                       (Algorand; default mainnet) or solana-localnet | solana-devnet
  --operator-id=N      on-chain operator id
  --node-id=N          on-chain node id for this endpoint
  --margin=PCT         percent added to upstream list prices when reselling a paid backend
  --relay-only         generate a transport-privacy relay config (no inference backend)
  --tee=dstack-tdx     write confidential mode for a Phala (dstack) CVM: attested passthrough to
                       the backend, which must be a Tinfoil router (require_model_repos is
                       filled from its model map) or xAI. Embed the result with
                       `+"`zs-node tee compose --config`"+`
  --offline            skip the models.dev catalog and HuggingFace lookups
  --no-chain           skip the on-chain operator/node and keystore preflight
  --report=PATH        also write the machine-readable interrogation report as JSON
  --trace=PATH         also write every probe HTTP exchange as JSONL ("-" for stdout).
                       Full request and response bodies; credentials redacted.
                       See "zs-node doctor -h" for what it's for
  --non-interactive    never prompt — every value must come from a flag or --from
  --yes                skip confirmations (probe cost, file overwrite)
  --dry-run            interrogate and render, print the result, write nothing

Probe modes:
  full     Reads metadata AND sends bounded, ≤16-token requests to establish
           what the deployment actually does: whether /v1/responses is native,
           whether streaming reports usage, and per model whether tool calls,
           reasoning efforts, and image input are accepted. This is the only
           way to learn that (say) a vLLM was started without
           --enable-auto-tool-choice. Against a non-local backend these cost
           real tokens, so the wizard asks first.
  passive  Metadata endpoints only. Free, but tool use / reasoning / vision
           stay unknown on vLLM and generic passthrough backends.
  none     Model list only.

Examples:
  zs-node init --base-url=http://127.0.0.1:8080/v1
  zs-node init --base-url=https://api.z.ai/api/paas/v4 --models=glm-4.6 --margin=20
  zs-node init --from=config.yaml --dry-run
  zs-node init --relay-only --network=mainnet --operator-id=7 --node-id=1 --non-interactive
  zs-node init --network=solana-devnet --base-url=http://127.0.0.1:8080/v1

On a Solana network the config carries a chain block (rail: solana) in place
of the algod and escrow_app_id settings, and the on-chain check reads the
program's operator and node accounts, the signing key's SOL, and whether the
keystore holds that key. "zs-node fund-signer --airdrop" funds the key on
devnet or a local validator once the config is written.

Nothing here submits a transaction, and no API key or mnemonic is ever written
to the generated file — keys come from the environment (see
https://github.com/TxnLab/zerosignal/blob/main/go/keystore/README.md).`)
}

// runInit is the testable body: everything flows through the passed streams.
func runInit(ctx context.Context, f initFlags, stdin io.Reader, stdout, stderr io.Writer) error {
	mode, err := probe.ParseMode(f.probeMode)
	if err != nil {
		return err
	}
	// When the config goes to stdout, the conversation must not: interleaving
	// prompts with the YAML would corrupt a redirect. The trace is JSONL and
	// would corrupt it the same way, so the two can't share stdout either.
	convOut := stdout
	if f.out == "-" {
		convOut = stderr
	}
	if f.trace == "-" && f.out == "-" {
		return fmt.Errorf("--trace=- and --config=- both write to stdout; send one of them to a file")
	}
	tracer, err := openTracer(f.trace, stdout)
	if err != nil {
		return err
	}
	defer tracer.Close()
	p := newPrompter(stdin, convOut, f.nonInteractive, f.assumeYes)

	// --from seeds every default from a config the operator already has.
	var prior *config.Config
	if f.from != "" {
		// loadEffectiveConfig, not loadConfig: the latter would replace a key
		// declared in the file with a placeholder, and the interrogation below
		// wants to reuse the operator's real key rather than ask for it again.
		prior, err = loadEffectiveConfig(f.from, f.apiKeyEnv, imageAPIKeyEnv)
		if err != nil {
			return fmt.Errorf("load --from %s: %w", f.from, err)
		}
		p.printf("Seeding defaults from %s\n", f.from)
	}

	plan := newPlanFromPrior(prior, mode, f.out)
	switch {
	case prior == nil:
		// Re-running over a config without --from keeps its ledger: a new
		// default here would start the node on an empty ledger and strand the
		// tickets it served but has not settled.
		if path := existingSettlementDBPath(f.out); path != "" {
			plan.SettlementDBPath = path
		}
	case !filepath.IsAbs(plan.SettlementDBPath) &&
		plan.SettlementDBPath == settlementDBPathFor(f.from) &&
		plan.SettlementDBPath != settlementDBPathFor(f.out):
		plan.Notes = append(plan.Notes, fmt.Sprintf(
			"zs.settlement_db_path %s is carried from %s, so a node run from the same directory as that config's node shares its ledger; set a path of its own unless this config replaces that one.",
			plan.SettlementDBPath, f.from))
	}

	if f.relayOnly || (prior != nil && prior.Zs.RelayOnly && f.baseURL == "") {
		plan.RelayOnly = true
		plan.HasLLM = false
	}
	// Refused before the interrogation, which a full probe pays for.
	if err := checkTEEFlag(f.tee, plan.RelayOnly); err != nil {
		return err
	}

	// --tee writes the block afresh, after the interrogation; without it a
	// --from block is carried as written.
	if f.from != "" && f.tee == "" {
		block, err := teeBlockFrom(f.from)
		if err != nil {
			return fmt.Errorf("read the tee block from %s: %w", f.from, err)
		}
		switch {
		case block == nil:
		case plan.RelayOnly:
			// The block configures confidential serving, and a relay serves no
			// model: the loader refuses tee.mode without an engine to seal.
			plan.Notes = append(plan.Notes, fmt.Sprintf(
				"WARN: tee: in %s is left out, since it configures confidential serving and a relay-only node serves no model.", f.from))
		default:
			plan.TEEBlock = append([]byte("# Confidential mode, carried from the --from config as written.\n"), block...)
			plan.Notes = append(plan.Notes, fmt.Sprintf(
				"tee: is carried from %s as written; the wizard does not ask about confidential mode (--tee writes it).", f.from))
		}
	}

	// On-chain identity comes FIRST and is validated (operator_id / node_id must
	// be non-zero — config.Load rejects 0). Doing it up front means a bad or
	// missing id fails immediately, instead of after the operator has answered
	// every model / pricing / serving question only for the final validation to
	// reject it.
	if err := askIdentity(ctx, f, p, plan); err != nil {
		return err
	}

	var rep *probe.Report
	if !plan.RelayOnly {
		rep, err = interrogate(ctx, f, p, plan, mode, prior, tracer)
		if err != nil {
			return err
		}
	}

	if f.report != "" && rep != nil {
		// When the config is going to stdout, keep the report off the same
		// stream — otherwise --report=- --config=- concatenates JSON onto YAML.
		reportOut := stdout
		if f.out == "-" {
			reportOut = stderr
		}
		if err := writeReport(f.report, rep, reportOut); err != nil {
			return err
		}
	}

	askServing(f, p, plan, prior)

	if f.tee != "" {
		// After askServing, whose listener and ledger path the dstack shape
		// overrides, and after the interrogation, whose models it pins.
		if err := applyTEE(plan, f.models != ""); err != nil {
			return err
		}
	}
	// The listen port is now final, so reconcile it against the node's
	// on-chain baseUrl (carried from the chain preflight). Deferred to here
	// because askServing and applyTEE are what fix plan.Listen.
	dstack := writesForDstack(f.tee, len(plan.TEEBlock) > 0, prior)
	if note := baseURLNote(plan.OnChainBaseURL, plan.Listen, plan.Solana, dstack); note != "" {
		plan.Notes = append(plan.Notes, note)
		p.printf("  %s\n", note)
	}

	if err := validatePlan(plan); err != nil {
		return err
	}

	rendered, err := renderConfig(plan)
	if err != nil {
		return err
	}

	// A node fronting an unauthenticated backend still has to satisfy the
	// passthrough provider's non-empty-key rule. WARN, because the node it just
	// wrote will not boot until the operator acts on this.
	if requiresAPIKeyEnv(plan.Provider) && os.Getenv(plan.APIKeyEnv) == "" {
		plan.Notes = append(plan.Notes, fmt.Sprintf(
			"WARN: llm.provider: openai_passthrough requires a non-empty %s at startup, even for a backend that needs no authentication. Export any placeholder value if yours is unauthenticated.",
			plan.APIKeyEnv))
		rendered, err = renderConfig(plan)
		if err != nil {
			return err
		}
	}

	// The proof that this file works: load it with the daemon's own loader.
	// Install a placeholder for the image key too, since an emitted image_llm
	// block requires one that (by design) never lives in the file.
	if _, err := validateRendered(rendered, plan.APIKeyEnv, imageAPIKeyEnv); err != nil {
		// The block is copied, not generated, so a refusal it alone causes
		// (a new backend its upstream_attestation does not fit, say) is the
		// --from file's to fix, not a wizard bug.
		if teeBlockIsTheCause(plan) {
			if f.tee != "" {
				return fmt.Errorf("the confidential mode --tee %s writes does not fit this backend's config: %w", f.tee, err)
			}
			return fmt.Errorf("the tee: block carried from %s does not fit the config this run generates: %w. "+
				"Edit tee: in %s to match, or remove it, and re-run", f.from, err, f.from)
		}
		fmt.Fprintf(stderr, "\nThe generated config did not pass validation:\n  %v\n\n", err)
		fmt.Fprintf(stderr, "%s\n", rendered)
		return fmt.Errorf("generated config failed validation (this is a wizard bug — the output above is the file it tried to write)")
	}
	if overrides := nodeEnvOverrides(); len(overrides) > 0 {
		p.printf("\nNote: %s set in this environment will override the file at runtime.\n",
			strings.Join(overrides, ", "))
	}

	return install(f, p, plan, rendered, stdout)
}

// settlementDBPathFor names the default ledger after the config being written.
// The path is relative to the working directory, so two nodes run from one
// directory (a localnet.yaml beside an operator's config.yaml) would otherwise
// share one ledger, and the localnet node would open the real node's tickets.
func settlementDBPathFor(configPath string) string {
	stem := strings.TrimSuffix(filepath.Base(configPath), filepath.Ext(configPath))
	if configPath == "-" || stem == "config" || stem == "" || stem == "." {
		return "./settlement.db"
	}
	return "./" + stem + ".settlement.db"
}

// existingSettlementDBPath reads zs.settlement_db_path from the config about
// to be overwritten, or "" when there is none. It reads that one key rather
// than loading the config, which would also need the config's keys in the
// environment.
func existingSettlementDBPath(configPath string) string {
	if configPath == "-" {
		return ""
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return ""
	}
	var doc struct {
		Zs struct {
			SettlementDBPath string `yaml:"settlement_db_path"`
		} `yaml:"zs"`
	}
	if yaml.Unmarshal(raw, &doc) != nil {
		return ""
	}
	return doc.Zs.SettlementDBPath
}

// newPlanFromPrior builds the starting plan: node defaults, overlaid with
// whatever an existing config already says.
func newPlanFromPrior(prior *config.Config, mode probe.Mode, configPath string) *configPlan {
	plan := &configPlan{
		// ":9090" binds all interfaces on both stacks (IPv4 + IPv6); a serving
		// node must be publicly reachable. (0.0.0.0 would be IPv4-only.)
		Listen:               ":9090",
		PrivateListen:        "127.0.0.1:9091",
		LogLevel:             "info",
		LogFormat:            "text",
		Network:              "mainnet",
		MaxActiveTickets:     16,
		SettlementDBPath:     settlementDBPathFor(configPath),
		SettlementLapseGrace: 300,
		BuiltinTools:         true,
		HasLLM:               true,
		ProbeMode:            string(mode),
		GeneratedAt:          time.Now().UTC().Format("2006-01-02"),
	}
	if prior == nil {
		return plan
	}
	plan.Listen = prior.Server.Listen
	plan.PrivateListen = prior.Server.PrivateListen
	// Carry the operator's customized values so a --from re-run doesn't silently
	// reset them to the wizard's defaults (these fields the wizard doesn't ask
	// about — it only ever preserves them). sse_keepalive is carried only when
	// it differs from the built-in default, so a default value stays unwritten.
	if k := prior.Server.SSEKeepAliveInterval; k > 0 && k != defaultSSEKeepalive {
		plan.SSEKeepalive = k.String()
	}
	// Carried for the same reason, and because a dstack node's drain must fit
	// its compose's stop grace: losing it on a re-run puts back defaults that
	// overrun it.
	if s := prior.Server; [3]time.Duration{s.DrainGrace, s.DrainTimeout, s.ShutdownTimeout} != defaultDrain {
		plan.Drain = &planDrain{s.DrainGrace.String(), s.DrainTimeout.String(), s.ShutdownTimeout.String()}
	}
	if prior.Logging.Format != "" {
		plan.LogFormat = prior.Logging.Format
	}
	if prior.Zs.SettlementLapseGraceSeconds > 0 {
		plan.SettlementLapseGrace = prior.Zs.SettlementLapseGraceSeconds
	}
	plan.LogLevel = prior.Logging.Level
	plan.Network = prior.Algod.Network
	if prior.Chain.Solana() {
		plan.Solana = true
		plan.SolanaNetwork = strings.ToLower(strings.TrimSpace(prior.Chain.Network))
		// The loaded config has NODE_CHAIN_* applied over the file, and a paid
		// RPC's URL carries its API key. A value from the environment supplies
		// itself at runtime, so only the file's own is written back.
		if _, env := os.LookupEnv("NODE_CHAIN_RPC_URL"); !env {
			plan.SolanaRPCURL = prior.Chain.RPCURL
		}
		if _, env := os.LookupEnv("NODE_CHAIN_WS_URL"); !env {
			plan.SolanaWSURL = prior.Chain.WSURL
		}
		if _, env := os.LookupEnv("NODE_CHAIN_PROGRAM_ID"); !env {
			plan.SolanaProgramID = prior.Chain.ProgramID
		}
		plan.SolanaSettings = solanaChainSettings(prior.Chain)
	}
	if r := prior.Rails.Solana; r != nil {
		rail := *r
		// As for NODE_CHAIN_* above: a value the environment supplied, an RPC
		// URL with its key in it above all, supplies itself at runtime.
		for env, field := range map[string]*string{
			"NODE_RAILS_SOLANA_CHAIN_NETWORK":    &rail.Chain.Network,
			"NODE_RAILS_SOLANA_CHAIN_RPC_URL":    &rail.Chain.RPCURL,
			"NODE_RAILS_SOLANA_CHAIN_WS_URL":     &rail.Chain.WSURL,
			"NODE_RAILS_SOLANA_CHAIN_PROGRAM_ID": &rail.Chain.ProgramID,
		} {
			if _, set := os.LookupEnv(env); set {
				*field = ""
			}
		}
		plan.SolanaRail = &rail
	}
	plan.OperatorID = prior.Zs.OperatorID
	plan.NodeID = prior.Zs.NodeID
	plan.EscrowAppID = prior.Zs.EscrowAppID
	plan.MaxActiveTickets = prior.Zs.MaxActiveTickets
	plan.SettlementDBPath = prior.Zs.SettlementDBPath
	plan.BuiltinTools = prior.Zs.BuiltinTools.IsEnabled()
	plan.RelayOnly = prior.Zs.RelayOnly
	plan.BaseURL = prior.LLM.OpenAI.BaseURL
	plan.Provider = prior.LLM.Provider
	// DefaultPricing is a *ModelPricing: a `default_pricing:` key whose
	// children are all commented out (the shape config.example.yaml ships)
	// unmarshals to nil, so planPricingFrom nil-checks it and returns nil for a
	// placeholder — carrying the cache-read rate and any long-context tier verbatim.
	if p := planPricingFrom(prior.Zs.DefaultPricing); p != nil {
		plan.DefaultPricing = p
	}
	return plan
}

// priorAllowsUpstreamRetention reports whether the config this run is rebuilding
// had released the OpenRouter privacy pin, so the probe sends the request that
// operator's node would.
//
// Nil prior — a fresh `init` with no `--from` — enforces, and that is the
// deliberate answer rather than an accident of the zero value: with no config to
// speak for the operator, the wizard has no evidence anyone chose to opt out,
// and the conservative probe is the one that reports what the node would serve
// under the shipped default. The visible cost is that a `:free` model is
// reported as unservable to an operator who intends to opt out later; the
// alternative cost is a wizard that quietly probes without a constraint the
// generated config will then apply.
//
// There is deliberately no wizard PROMPT for the opt-out. Releasing the pin is a
// privacy decision that should be a deliberate hand edit, the way
// upstream_zdr_declared is reached today — not something a `--yes` run can walk
// an operator into.
func priorAllowsUpstreamRetention(prior *config.Config) bool {
	return prior != nil && prior.LLM.PermitsUpstreamRetention()
}

// interrogate runs the probe and folds the result into the plan: provider,
// base URL, the two behavior-derived knobs, the model catalog, and pricing.
func interrogate(ctx context.Context, f initFlags, p *prompter, plan *configPlan, mode probe.Mode, prior *config.Config, tracer *probe.Tracer) (*probe.Report, error) {
	return interrogateWith(ctx, f, p, plan, mode, prior, tracer, probe.Interrogate)
}

// interrogateWith is interrogate with the probe call injected, so a test can
// observe the Target it builds.
//
// Same reason as checkBackendWith: the wizard constructs its own probe client, no
// fixture here reaches a transport, and without this seam
// priorAllowsUpstreamRetention could keep passing its own test while the call
// site below quietly dropped the field — re-probing an opted-out operator's
// backend under a pin their node no longer sends, which silently drops from the
// regenerated catalog exactly the models the opt-out exists to serve.
func interrogateWith(ctx context.Context, f initFlags, p *prompter, plan *configPlan, mode probe.Mode, prior *config.Config, tracer *probe.Tracer, interrogateFunc interrogateFn) (*probe.Report, error) {
	p.section("Backend")

	base := f.baseURL
	if base == "" {
		base = plan.BaseURL
	}
	base, err := p.askRequired("Backend OpenAI-compatible API root (include /v1 or equivalent)", base)
	if err != nil {
		return nil, err
	}

	var rep *probe.Report
	apiKey := ""
	catalog, gwErr := map[string]gatewayCatalogEntry(nil), error(nil)
	if lookForGateway(f, prior) {
		catalog, gwErr = tinfoilGatewayFetcher(ctx, base)
		// A gateway config whose gateway does not answer must not fall
		// through to the probe, which would ask for a key and send the
		// gateway unsealed requests it can only refuse.
		if gwErr != nil && priorIsGateway(prior) && sameHost(base, prior.LLM.OpenAI.BaseURL) {
			return nil, fmt.Errorf("%s is a Tinfoil gateway in %s, and its catalog did not answer: %w", base, f.from, gwErr)
		}
	}
	if catalog != nil && gwErr == nil {
		if err := checkGatewayMode(f, prior, base); err != nil {
			return nil, err
		}
		if fixed, ok := gatewayBase(base); ok {
			p.printf("  (base URL corrected from %s to %s)\n", base, fixed)
			base = fixed
		}
		// No key is asked for: nothing here is sent to the gateway but public
		// reads of its catalog and of replicas' attestation documents. The
		// node reads the key at startup.
		p.printf("  %s is a Tinfoil inference gateway. It refuses any request not sealed to an\n"+
			"  enclave the node appraises, so init reads its catalog in place of a probe.\n", base)
		listed, listErr := tinfoilListFetcher(ctx)
		var carried []string
		if f.tee == "" && priorIsGateway(prior) {
			carried = slices.Clone(prior.TEE.UpstreamAttestation.RequireModelRepos)
		}
		lk := gatewayLookups{listed: listed, listErr: listErr, config: tinfoilEnclaveFetcher, platform: tinfoilPlatformFetcher}
		if rep, err = gatewayReport(ctx, p, base, catalog, lk, splitCSV(f.models), carried); err != nil {
			return nil, err
		}
		plan.teeUpstream = &teeUpstream{gateway: catalog}
		plan.ProbeMode = string(probe.ModePassive) // nothing was probed, whatever --probe asked
	} else {
		apiKey = os.Getenv(f.apiKeyEnv)
		if apiKey == "" && prior != nil && prior.LLM.OpenAI.APIKey != apiKeyPlaceholder {
			// A --from config may declare the key in the file. That is a valid
			// place for it (config.Load takes either), so reuse it rather than
			// asking the operator to re-enter a key they already configured.
			if apiKey = prior.LLM.OpenAI.APIKey; apiKey != "" {
				p.printf("  (using llm.openai.api_key from %s)\n", f.from)
			}
		}
		if apiKey == "" {
			// No key in the environment or the file, so ask for one to probe
			// with. It's used only for this interrogation and is never written to
			// the config; a blank answer means the backend needs no auth.
			p.printf("  (%s is unset)\n", f.apiKeyEnv)
			apiKey = p.askSecret("Upstream API key to probe with (input hidden; leave blank if none; not written to the config)")
		}
		if apiKey == "" {
			p.printf("  (probing without an Authorization header)\n")
		} else {
			p.printf("  (probing with the supplied key; it will NOT be written to the config)\n")
		}

		// Active probes cost tokens against a paid endpoint. Local backends are
		// free, so they run without asking.
		if mode == probe.ModeFull && !probe.IsLocalTarget(ctx, base) {
			p.printf("\n%s is not a local address. A full probe sends a few dozen\n", base)
			p.printf("very small requests (1-16 output tokens each) per model, which costs money\n")
			p.printf("(one probe asks for an over-large output budget to learn the model's\n")
			p.printf("ceiling; a backend that clamps rather than refuses generates until the\n")
			p.printf("probe hangs up, so that one costs a little more than the others)\n")
			p.printf("on a metered backend.\n")
			if !p.confirm("Run the full probe?", true) {
				mode = probe.ModePassive
				plan.ProbeMode = string(mode)
				p.printf("  falling back to passive metadata only\n")
			}
		}

		cacheDir := ""
		if home, err := os.UserCacheDir(); err == nil {
			cacheDir = filepath.Join(home, "zs-node")
		}
		opts := probe.Options{
			Mode:       mode,
			Models:     splitCSV(f.models),
			Offline:    f.offline,
			CacheDir:   cacheDir,
			CatalogURL: probe.DefaultCatalogURL,
			Tracer:     tracer,
			// The wizard WRITES translate_responses_to_chat, so it needs the
			// evidence doctor uses to check it. Deciding it from the endpoint
			// matrix alone was guessing from a trivial no-tools POST: that misses
			// both a backend whose /responses collapses on the first tool round,
			// and one whose emulation path a strict upstream rejects. Full mode
			// only — the cost prompt already covers the extra calls.
			CompareResponsesPaths: mode == probe.ModeFull,
		}

		p.printf("\nInterrogating %s ...\n", base)
		rep, err = interrogateFunc(ctx,
			probe.Target{BaseURL: base, APIKey: apiKey, AllowUpstreamRetention: priorAllowsUpstreamRetention(prior)},
			opts, slog.New(slog.DiscardHandler))
		if err != nil {
			return nil, err
		}
		if f.tee != "" {
			// Before the gate, which drops a model whose id names no repo, as a
			// Tinfoil router's ids do.
			plan.teeUpstream = lookUpTEEUpstream(ctx, p, rep, base, splitCSV(f.models),
				tinfoilMapFetcher, tinfoilEnclaveFetcher)
		}
	}
	probe.ResolveIdentity(ctx, rep, existingSources(prior), f.offline, nil)

	p.printf("\n%s\n", rep.Summary())
	if rep.ActiveCalls > 0 {
		p.printf("(%d probe requests sent)\n", rep.ActiveCalls)
	}

	if rep.Runtime == probe.RuntimeUnknown && len(rep.Models) == 0 {
		return rep, fmt.Errorf("could not reach an OpenAI-compatible backend at %s", base)
	}

	plan.Runtime = string(rep.Runtime)
	plan.RuntimeVersion = rep.Version
	plan.BaseURL = rep.ResolvedBase
	plan.Provider = rep.Provider
	plan.APIKeyEnv = f.apiKeyEnv
	plan.TranslateResponsesToChat = rep.TranslateResponsesToChat()
	plan.HasLLM = true
	// A server-wide slot count (llama.cpp's /props.total_slots). Adopted only
	// when it LOWERS the incumbent: config.Load always seeds the global to 16,
	// so "the operator omitted it" and "the operator wrote 16" are
	// indistinguishable, and raising a number they may have chosen is the
	// direction that costs them. Lowering it is the direction that protects a
	// payer. Kronk takes the per-model path in resolveCapacity instead.
	if s := rep.SuggestedMaxActiveTickets; s > 0 && (prior == nil || s < plan.MaxActiveTickets) {
		plan.MaxActiveTickets = s
		plan.MaxActiveTicketsWhy = fmt.Sprintf("Matches the backend's own concurrency (%s reports %d slots).",
			rep.Runtime, s)
	}
	for _, fd := range rep.Findings {
		if fd.Severity != probe.SeverityInfo {
			plan.Notes = append(plan.Notes, strings.ReplaceAll(fd.String(), "\n    ", " "))
		}
	}

	if rep.Runtime == probe.RuntimeVertexAI {
		return rep, fmt.Errorf("Vertex AI needs an operator-declared model list and ADC credentials — see the vertexai block in config.example.yaml; the wizard cannot enumerate its models")
	}

	margin := askModels(f, p, plan, rep, prior,
		newGatewayPricer(ctx, rep.ResolvedBase, apiKey, f.offline, tracer))
	// Before askImageModels, so plan.Models still holds only chat models: an
	// image model's throughput is the operator's own knowledge (a ComfyUI Cloud
	// tier cap, say), not something the chat backend reported.
	resolveCapacity(plan, rep, prior)
	askSizing(p, plan, rep, prior)
	askImageModels(f, p, plan, rep, prior, margin)
	askImageTools(p, plan)
	return rep, nil
}

// resolveCapacity sizes the ticket cap from what the backend says it will admit.
//
// Kronk is the case this exists for: a multi-model pool publishing a per-model
// admission capacity (running + queued). Both errors cost, in different
// currencies. Too high and the node admits work the backend won't run, with the
// payer's escrow already open when the excess stalls or is rejected upstream —
// they are refunded in full, but they lose the round trip and the operator eats
// a settle that earns nothing. Too low and reserves are turned away with 429
// before they ever reach a backend that had room, so paid work routes elsewhere
// while the hardware idles.
//
// The result is collapsed into the global zs.max_active_tickets when every
// model agrees, rather than emitted as N identical per-model overrides. The
// global is written unconditionally anyway, and it is what any id NOT listed
// under zs.models inherits — every upstream-discovered model, once
// default_pricing is set — so leaving it at the wizard default while overriding
// the enumerated models would reintroduce the bug for exactly the models the
// operator didn't name.
func resolveCapacity(plan *configPlan, rep *probe.Report, prior *config.Config) {
	type sized struct {
		idx      int
		value    int
		backend  int
		declared bool
	}
	var signalled []sized

	for i := range plan.Models {
		pm := &plan.Models[i]
		m := rep.Model(pm.ID)
		if m == nil || m.MaxConcurrency == 0 {
			// No signal. Whatever the operator declared stands verbatim — there
			// is nothing to check it against.
			pm.MaxActiveTickets = existingMaxActiveTickets(prior, pm.ID)
			continue
		}
		backend := int(m.MaxConcurrency)
		value, declared := backend, false
		if d := existingMaxActiveTickets(prior, pm.ID); d > 0 {
			declared = true
			// Keep a lower operator cap — under-admitting is a throughput
			// choice, and doctor only warns about it. Clamp a higher one: that
			// is the direction doctor fails on, and the wizard's rule is to drop
			// what doctor fails on and keep what it warns about.
			value = min(d, backend)
			if d > backend {
				plan.Notes = append(plan.Notes, fmt.Sprintf(
					"%s: lowered max_active_tickets from %d to %d — the backend runs at most %d concurrent requests for this model, and admitting more means the payer's escrow is already open when the excess stalls or is rejected upstream.",
					pm.ID, d, backend, backend))
			}
		}
		signalled = append(signalled, sized{idx: i, value: value, backend: backend, declared: declared})
	}
	if len(signalled) == 0 {
		return
	}

	values := make([]int, len(signalled))
	for i, s := range signalled {
		values[i] = s.value
	}
	// The incumbent breaks ties only when it is a number the operator settled
	// on. Without a --from it is the wizard's own default, so a pool that
	// happens to contain that number would take the tie on a coincidence — and
	// toward the larger value, which is the side that bills a payer. Same
	// prior != nil test operatorCapped makes below, for the same reason.
	incumbent := 0
	if prior != nil {
		incumbent = plan.MaxActiveTickets
	}
	target := modeCapacity(values, incumbent)
	global := target
	// A --from global lower than what the backend offers is the operator
	// capping throughput on purpose; same rule as the per-model merge above.
	// With no prior there is no such intent — the number is the wizard's own
	// default, so the backend wins outright.
	operatorCapped := prior != nil && plan.MaxActiveTickets < target
	if operatorCapped {
		global = plan.MaxActiveTickets
	}
	plan.MaxActiveTickets = global
	if !operatorCapped {
		plan.MaxActiveTicketsWhy = fmt.Sprintf(
			"Matches what %s says it will admit at once (running plus queued).", rep.Runtime)
	}

	for _, s := range signalled {
		value := s.value
		if operatorCapped && value > global {
			// The operator's global is a ceiling over the whole node, so a model
			// the backend would take more of still honors it. An explicit
			// per-model declaration below it survives, because it is the more
			// specific statement of the same intent.
			value = global
		}
		plan.Models[s.idx].MaxActiveTickets = value
		if value != global && !s.declared {
			plan.Models[s.idx].MaxActiveTicketsWhy = fmt.Sprintf(
				"%s admits %d concurrent requests for this model, unlike the rest.", rep.Runtime, value)
		}
	}
	// A per-model value equal to the global states nothing the global doesn't,
	// so emit it as inherit. The pass runs over every model rather than just the
	// signalled ones, because a no-signal model's carried-over override can
	// match the number the pool just moved the global to.
	for i := range plan.Models {
		if plan.Models[i].MaxActiveTickets == global {
			plan.Models[i].MaxActiveTickets = 0
			plan.Models[i].MaxActiveTicketsWhy = ""
		}
	}
	// The number above which raising the global starts buying refusals for a
	// model we have evidence about: the smallest capacity among the models that
	// inherit it. A model carrying its own cap is out of the global's reach and
	// so out of this. askServing warns against exceeding it.
	for _, s := range signalled {
		if plan.Models[s.idx].MaxActiveTickets != 0 {
			continue
		}
		if plan.CapacityCeiling == 0 || s.backend < plan.CapacityCeiling {
			plan.CapacityCeiling = s.backend
		}
	}
}

// modelsWithOwnCapacity lists the models carrying a per-model
// max_active_tickets, i.e. the ones the global prompt will not move.
func modelsWithOwnCapacity(plan *configPlan) []string {
	var out []string
	for _, m := range plan.Models {
		if m.MaxActiveTickets > 0 {
			out = append(out, m.ID)
		}
	}
	return out
}

// modeCapacity picks the global from the per-model values: the most common one,
// so the fewest models need an override and an unlisted id inherits the number
// most of the pool actually uses.
//
// Ties prefer the incumbent global, and 0 means there is no incumbent to
// prefer. In a pool where every capacity is distinct nothing has a majority,
// and breaking the tie by size alone would rewrite a global the operator
// already settled on — halving what every unlisted model inherits, on nothing
// more than the arrival of a second, smaller model. With no incumbent the
// smallest value takes the tie, which is the direction that can only cost
// throughput.
func modeCapacity(values []int, incumbent int) int {
	counts := map[int]int{}
	for _, v := range values {
		counts[v]++
	}
	// Ascending, so the smallest value holds a tie unless a larger one is the
	// incumbent. Sorted rather than map order because the answer goes into a
	// generated file and must not vary run to run.
	best := 0
	for _, v := range slices.Sorted(maps.Keys(counts)) {
		switch {
		case best == 0, counts[v] > counts[best]:
			best = v
		case counts[v] == counts[best] && v == incumbent:
			best = v
		}
	}
	return best
}

// askSizing confirms each chat model's output ceiling.
//
// This is the one capability the wizard ASKS about rather than only reporting,
// because unlike tool_use or the modalities it is frequently undiscoverable and
// its absence is not neutral. When context.max_output_tokens is missing, every
// caller that omits max_tokens falls back to
// clamp(context_window/4, 256, selection.DefaultMaxOutputCeiling) — so on a
// large-window model the operator's answers are silently capped at 32768 tokens
// no matter how big the window is, and a caller that DOES ask for more hits no
// node-side cap at all, reaches the backend, and 400s after the payer's escrow
// is already open. Discovery covers it only sometimes: models.dev has it for
// well-known models (and --offline removes even that), and the active probe
// learns it only from a backend that rejects an over-large max_tokens by naming
// an output cap rather than the context length.
//
// A zero answer is legitimate and means "no separate cap beyond context_window".
func askSizing(p *prompter, plan *configPlan, rep *probe.Report, prior *config.Config) {
	var chat []int
	for i := range plan.Models {
		if plan.Models[i].Image == nil {
			chat = append(chat, i)
		}
	}
	if len(chat) == 0 {
		return
	}

	p.section("Sizing")
	p.printf("Each model's output ceiling, advertised on /v1/zs/details and enforced at\n")
	p.printf("reserve time. Callers that don't ask for a specific number get this one, so\n")
	p.printf("leaving it unset caps long answers at %d tokens regardless of the window.\n",
		selection.DefaultMaxOutputCeiling)
	p.printf("Enter 0 for no separate cap beyond the context window.\n")

	for _, i := range chat {
		pm := &plan.Models[i]
		// Work on a local block and attach it only if it ends up carrying
		// something, so answering 0 on a model that had no discovered context
		// data doesn't leave a childless `context:` key in the file.
		ctx := pm.Context
		if ctx == nil {
			ctx = &planContext{}
		}

		def, origin := sizingDefault(ctx, rep.Model(pm.ID), existingMaxOutput(prior, pm.ID))
		// The pre-filled value has to be one the wizard would ACCEPT. It often
		// isn't: a --from re-run over a config the OLD probe wrote carries
		// max_output_tokens == context_window verbatim, and that is exactly the
		// config `zs-node doctor` tells operators to fix by re-running this
		// wizard. Offering it unchanged would make Enter (and EOF, which askUint
		// reads as Enter) re-trigger the refusal below forever, and would make
		// --non-interactive abort the whole run on validatePlan with a number the
		// operator never typed.
		if lowered, ok := demoteUnroutableCap(def, ctx.ContextWindow); ok {
			p.printf("\n%s: the %s value %d is at or above the %d-token context window; "+
				"suggesting %d instead.\n", pm.ID, origin, def, ctx.ContextWindow, lowered)
			def, origin = lowered, originLabelSuggested
		}

		p.printf("\n%s\n", pm.ID)
		if ctx.ContextWindow > 0 {
			p.printf("  context window %d\n", ctx.ContextWindow)
		} else {
			p.printf("  context window not discovered — the node will not bound input against one\n")
		}
		answer := p.askUint(fmt.Sprintf("  max output tokens (%s)", origin), def)

		// The unroutable shape, refused here as well as in validatePlan so the
		// operator gets a plain explanation at the point they typed it rather
		// than an error after the whole wizard. Bounded like every other re-ask
		// in init_prompt.go; falling back to the (already safe) default rather
		// than looping is what guarantees termination on a non-tty stdin.
		for attempt := 0; attempt < sizingRetries && ctx.ContextWindow > 0 &&
			answer >= ctx.ContextWindow && !p.silent; attempt++ {
			p.printf("  (%d must be below the %d-token context window — the reservation is "+
				"input + output, so a cap at or above the window leaves no room for a prompt "+
				"and this node would never be selected)\n", answer, ctx.ContextWindow)
			answer = p.askUint(fmt.Sprintf("  max output tokens (%s)", origin), def)
		}
		if lowered, ok := demoteUnroutableCap(answer, ctx.ContextWindow); ok {
			answer = lowered
		}

		ctx.MaxOutputTokens = answer
		if !ctx.empty() {
			pm.Context = ctx
		}
		if answer != 0 && origin != originLabelConfig {
			pm.SizingWhy = origin
		}
	}
}

// sizingRetries bounds the re-ask on an unroutable answer, matching askRequired
// / confirm / choose in init_prompt.go. Unbounded is not an option: readLine
// returns "" on EOF by design, and askUint turns "" into the default.
const sizingRetries = 3

// demoteUnroutableCap lowers a max_output_tokens that is at or above the context
// window to the proportionate suggestion, reporting whether it changed anything.
//
// A cap at or above the window can never be served — the reservation covers
// input + output, so the fit check becomes input + window <= window — and the
// wizard must never emit one. Zero (no separate cap) and an undeclared window
// are both left alone. The floor case matters too: for a window at or below
// MinDerivedMaxOutput (256) the proportionate suggestion IS the window, so fall
// back to half the window there rather than handing back another rejected value.
func demoteUnroutableCap(cap, window uint64) (uint64, bool) {
	if cap == 0 || window == 0 || cap < window {
		return cap, false
	}
	lowered := selection.DeriveMaxOutput(window, 0, selection.DefaultMaxOutputCeiling)
	if lowered >= window {
		lowered = window / 2
	}
	return lowered, true
}

// originLabel* name where a sizing default came from, for the prompt and for the
// generated config's breadcrumb.
const (
	originLabelConfig    = "your existing config"
	originLabelSuggested = "suggested"
)

// sizingDefault picks the value to pre-fill and says where it came from:
// the operator's own declared value first (a re-run must never silently
// overwrite a hand-set cap), then whatever discovery found, then a suggestion.
//
// The suggestion mirrors selection.DeriveMaxOutput's proportionate branch,
// clamp(ctx/4, 256, DefaultMaxOutputCeiling), which is the right shape for a CAP
// rather than a default: DeriveMaxOutput takes a declared value verbatim, so a
// too-large cap tightens the fit check (input + declared <= window) and starves
// the prompt. Leaving three quarters of the window for input is the safe guess.
func sizingDefault(ctx *planContext, m *probe.Model, prior uint64) (uint64, string) {
	if prior > 0 {
		return prior, originLabelConfig
	}
	if ctx.MaxOutputTokens > 0 {
		origin := originLabelSuggested
		if m != nil {
			if o := m.Origins["max_output_tokens"]; o != "" {
				origin = string(o)
			}
		}
		return ctx.MaxOutputTokens, origin
	}
	if ctx.ContextWindow == 0 {
		return 0, "nothing discovered"
	}
	return selection.DeriveMaxOutput(ctx.ContextWindow, 0, selection.DefaultMaxOutputCeiling),
		originLabelSuggested
}

// existingMaxOutput reads an operator's own declared cap out of the config a
// --from re-run started from, so answering the prompt with enter keeps it.
func existingMaxOutput(cfg *config.Config, id string) uint64 {
	if cfg == nil {
		return 0
	}
	mc, ok := cfg.Zs.Models[id]
	if !ok || mc.Context == nil {
		return 0
	}
	return mc.Context.MaxOutputTokens
}

// existingMaxActiveTickets reads an operator's own per-model concurrency
// override out of the config a --from re-run started from. 0 means none was
// declared — the key is omitempty, so absent and zero are the same thing here.
// (The GLOBAL is not like this: config.Load always seeds it to 16, so
// "omitted" and "wrote 16" are indistinguishable there.)
func existingMaxActiveTickets(cfg *config.Config, id string) int {
	if cfg == nil {
		return 0
	}
	return cfg.Zs.Models[id].MaxActiveTickets
}

// imageToolCand is a candidate image model for an image_tools binding: its id
// and the per-image rate for that surface (image_rate for generation,
// image_edit_rate for edit — the model's own standalone rate).
type imageToolCand struct {
	id   string
	rate float64
}

// pickImageTool offers to enable one image-tool surface. When more than one
// image model can serve it, the operator chooses which to bind; the tool's rate
// is always that model's standalone rate. Returns nil when declined or when no
// image model serves the surface.
func pickImageTool(p *prompter, surface string, cands []imageToolCand, nChat int) *planImageTool {
	if len(cands) == 0 {
		return nil
	}
	if !p.confirm(fmt.Sprintf("Offer image %s as a built-in tool to %d tool-capable chat model(s)?", surface, nChat), false) {
		return nil
	}
	c := cands[0]
	if len(cands) > 1 {
		ids := make([]string, len(cands))
		for i, x := range cands {
			ids[i] = x.id
		}
		c = cands[p.choose(fmt.Sprintf("Which image model should the %s tool dispatch into?", surface), ids, 0)]
	}
	return &planImageTool{Model: c.id, Rate: c.rate}
}

// askImageTools offers to wire the discovered image models into the tool-capable
// chat models as built-in image generation / edit tools (the model invokes them
// mid-conversation; the image model id never leaks into prompts). It runs after
// askModels + askImageModels so plan.Models holds both the chat models (with
// their tool-use capability) and the chosen image models (with their rates).
func askImageTools(p *prompter, plan *configPlan) {
	// Tool-capable chat models, plus every image model that serves each surface
	// (with a positive rate — there are no free image tools).
	var chatIdx []int
	var genCands, editCands []imageToolCand
	for i := range plan.Models {
		m := &plan.Models[i]
		if m.Image != nil {
			if m.Image.HasRate() && *m.Image.Rate > 0 {
				genCands = append(genCands, imageToolCand{m.ID, *m.Image.Rate})
			}
			if m.Image.HasEditRate() && *m.Image.EditRate > 0 {
				editCands = append(editCands, imageToolCand{m.ID, *m.Image.EditRate})
			}
			continue
		}
		if m.Context != nil && m.Context.ToolUse != nil && *m.Context.ToolUse {
			chatIdx = append(chatIdx, i)
		}
	}
	if len(chatIdx) == 0 || (len(genCands) == 0 && len(editCands) == 0) {
		return
	}

	p.section("Image tools")
	p.printf("Your chat models can call image generation/edit as built-in tools\n")
	p.printf("(dispatched into a configured image model; usage bills as one receipt).\n")

	gen := pickImageTool(p, "generation", genCands, len(chatIdx))
	edit := pickImageTool(p, "edit", editCands, len(chatIdx))
	if gen == nil && edit == nil {
		return
	}

	for _, i := range chatIdx {
		it := &planImageTools{}
		if gen != nil {
			it.Generation = &planImageTool{Model: gen.Model, Rate: gen.Rate}
		}
		if edit != nil {
			it.Edit = &planImageTool{Model: edit.Model, Rate: edit.Rate}
		}
		plan.Models[i].ImageTools = it
	}
	// Image tools are only registered when the built-in tools subsystem is on
	// (main.go early-returns with none when it's disabled), so turn it on — this
	// also becomes the default for the askServing prompt that runs next.
	plan.BuiltinTools = true
	plan.Notes = append(plan.Notes,
		"image_tools enabled on tool-capable chat models — the model can generate/edit images inline. Built-in tools were turned on (required for image tools to register).")
}

// askImageModels offers the discovered image-generation models (those the probe
// flagged via image_price) and, for each chosen one, emits an image: block
// priced from the upstream per-image cost plus the operator's margin. Selecting
// any image model turns on the openai_passthrough image_llm backend pointed at
// the same upstream. Decoupled from askModels' chat flow so it runs even when no
// chat model is serveable.
func askImageModels(f initFlags, p *prompter, plan *configPlan, rep *probe.Report, prior *config.Config, margin float64) {
	var imageIDs []string
	for _, m := range rep.Models {
		if m.ImageModel {
			imageIDs = append(imageIDs, m.ID)
		}
	}
	if len(imageIDs) == 0 {
		return
	}
	sort.Strings(imageIDs)

	p.section("Image models")
	p.printf("%d image-generation model(s) found. These are served via the\n", len(imageIDs))
	p.printf("openai_passthrough image backend (/v1/images/generations + edits).\n")

	chosen := imageIDs
	if names := splitCSV(f.imageModels); len(names) > 0 {
		chosen = names
	} else {
		chosen = p.askList("Serve which image models?", imageIDs, imageIDs)
	}
	if len(chosen) == 0 {
		return
	}

	// Per-image rate = upstream image_price × (1 + margin). Reuse the margin
	// askModels already resolved; only prompt if it's still unset (e.g. an
	// image-only backend where the chat pricing flow never ran).
	if margin < 0 {
		margin = p.askFloat("Margin to add to upstream image prices (percent)", 10)
	}

	for _, id := range chosen {
		m := rep.Model(id)
		if m == nil {
			p.printf("  skipping %q — not advertised by the backend\n", id)
			continue
		}
		var img *planImage
		if existing := existingImage(prior, id); existing != nil {
			img = existing // an operator's own declared rates survive a re-run
		} else {
			var rate float64
			if m.ImageUpstreamCostUSD > 0 {
				// Known upstream per-image cost → gross up by the margin.
				rate = applyImageMargin(m.ImageUpstreamCostUSD, margin)
			} else {
				// The upstream advertised no per-image price (image_price absent
				// from /v1/models), so there's nothing to margin — ask the
				// operator for the rate they want to charge (a note records it).
				rate = round4(p.askFloat(fmt.Sprintf("Per-image rate to charge for %q (USD; no upstream price advertised)", id), 0.07))
				plan.Notes = append(plan.Notes,
					fmt.Sprintf("%s: no upstream image price was advertised — image_rate is your entered value, not a marked-up cost.", id))
			}
			// Default both generation and edit to the same rate so /v1/images/edits
			// works out of the box; the operator can tune image_edit_rate (xAI
			// bills edits for input + output images).
			editRate := rate
			img = &planImage{Rate: &rate, EditRate: &editRate}
		}
		plan.Models = append(plan.Models, planModel{ID: id, Image: img})
	}

	plan.HasImageLLM = true
	plan.ImageBaseURL = rep.ResolvedBase
	plan.ImageAPIKeyEnv = imageAPIKeyEnv
	plan.Notes = append(plan.Notes,
		"image models are served via image_llm.provider: openai_passthrough — set the upstream key in "+imageAPIKeyEnv+"; image_edit_rate defaults to image_rate, adjust if you serve edits.")
}

// askModels decides which discovered models go into the catalog and what they
// cost. Models the provenance gate would drop are excluded by default — a
// dropped model is advertised to nobody, so shipping one is worse than
// omitting it.
// askModels returns the margin it resolved (prompted-for or the CLI flag) so a
// later step (askImageModels) can reuse it instead of prompting twice.
// gatewayPricingFn fetches worst-case per-endpoint rates for the given model
// ids. nil when the backend isn't an aggregator we can price this way, or when
// the run is offline — every caller treats a nil fn and an empty result the
// same, so the catalog price stands.
type gatewayPricingFn func(ids []string) map[string]probe.GatewayRates

// newGatewayPricer returns the pricing fn for this run, or nil to keep catalog
// list prices.
//
// BOTH conditions are load-bearing and neither is redundant. Without the
// offline check an `--offline` run reaches the network, which that flag exists
// to prevent. Without the OpenRouter check every backend — a loopback Ollama,
// a self-hosted vLLM — gets `/models/{id}/endpoints` fired at it once per
// selected model, on a path only OpenRouter serves.
//
// Extracted from interrogate so both halves are reachable from a test; inline
// they were only exercised by a full wizard run against a live gateway.
func newGatewayPricer(ctx context.Context, base, apiKey string, offline bool, tracer *probe.Tracer) gatewayPricingFn {
	if offline || !probe.IsOpenRouter(base) {
		return nil
	}
	target := probe.Target{BaseURL: base, APIKey: apiKey}.WithTracer(tracer)
	return func(ids []string) map[string]probe.GatewayRates {
		return probe.OpenRouterWorstCasePricing(ctx, target, ids)
	}
}

// applyGatewayPricing replaces each selected model's catalog list price with the
// worst case across the endpoints the gateway might actually route to, and tells
// the operator when the two differ.
//
// An aggregator serves one model id from several upstreams at different prices
// and picks one per request, but every catalog quotes a single figure — the
// cheap one. Measured on google/gemini-3.7-flash: models.dev and OpenRouter's
// own /v1/models both say $0.375/M input, while its six live endpoints span
// $0.1875–$1.35/M. The node signs ONE rate onto a ticket, so pricing from the
// catalog loses money on every request routed to a dearer endpoint.
func applyGatewayPricing(gw gatewayPricingFn, p *prompter, plan *configPlan, rep *probe.Report, chosen []string) {
	if gw == nil || len(chosen) == 0 {
		return
	}
	p.printf("Reading upstream rate cards for %d model(s) ...\n", len(chosen))
	rates := gw(chosen)
	if len(rates) == 0 {
		// Soft-fail: an unreachable or changed endpoints API leaves the catalog
		// price in place rather than blocking the wizard.
		p.printf("  no per-endpoint rates available — using catalog list prices\n")
		return
	}
	for _, note := range probe.ApplyGatewayRates(rep, rates) {
		p.printf("  %s\n", note)
		plan.Notes = append(plan.Notes, note)
	}
}

func askModels(f initFlags, p *prompter, plan *configPlan, rep *probe.Report, prior *config.Config, gw gatewayPricingFn) float64 {
	p.section("Models")
	if len(rep.Models) == 0 {
		return f.margin
	}

	var all, serviceable []string
	embeddings, unsupported, incompatible := 0, 0, 0
	incompatibleWhy := map[string]int{}
	for _, m := range rep.Models {
		// Image-generation models are offered separately (askImageModels) and
		// served via the image backend, not as chat models — keep them out of
		// the chat candidate lists entirely.
		if m.ImageModel {
			continue
		}
		// A model whose output modality the node can't serve (video/audio) is
		// never a chat candidate — excluded quietly with a single note below.
		if m.Unsupported {
			unsupported++
			continue
		}
		// Structurally unservable regardless of modality — an async batch
		// endpoint, or a meta-router with no quotable price. Counted BY REASON:
		// on an aggregator these dominate the exclusions (60 `:batch` variants
		// against 416 models on OpenRouter), so a bare total would leave the
		// operator guessing why a third of the catalog vanished.
		if m.Incompatible {
			incompatible++
			incompatibleWhy[m.IncompatibleReason]++
			continue
		}
		all = append(all, m.ID)
		// An embedding model can't be served here — the node has no
		// /v1/embeddings route — so it's never a candidate regardless of
		// provenance. It's excluded even from an explicit --models selection.
		if m.Embedding {
			embeddings++
			continue
		}
		if m.Provenance != probe.ProvenanceFails {
			serviceable = append(serviceable, m.ID)
		}
	}
	sort.Strings(all)
	sort.Strings(serviceable)

	if embeddings > 0 {
		note := fmt.Sprintf("%d embedding model(s) excluded — this node serves chat and image models, not embeddings.", embeddings)
		p.printf("%s\n", note)
		plan.Notes = append(plan.Notes, note)
	}
	if unsupported > 0 {
		note := fmt.Sprintf("%d model(s) excluded — their output modality (e.g. video) has no route on this node.", unsupported)
		p.printf("%s\n", note)
		plan.Notes = append(plan.Notes, note)
	}
	if incompatible > 0 {
		for _, reason := range slices.Sorted(maps.Keys(incompatibleWhy)) {
			note := fmt.Sprintf("%d model(s) excluded — %s.", incompatibleWhy[reason], reason)
			p.printf("%s\n", note)
			plan.Notes = append(plan.Notes, note)
		}
	}
	if dropped := len(all) - len(serviceable) - embeddings; dropped > 0 {
		p.printf("%d model(s) have no checkable identity and would be dropped by the\n", dropped)
		p.printf("always-on provenance gate. They are excluded unless you declare a source.\n")
	}

	chosen := serviceable
	if names := splitCSV(f.models); len(names) > 0 {
		chosen = names
	} else {
		chosen = p.askListFiltered("Serve which models?", all, serviceable)
	}

	// Drop any chosen model the provenance gate would reject — including one
	// named explicitly via --models. Emitting it would produce a catalog entry
	// with no `source:`, which the always-on gate silently drops at runtime, so
	// the operator would ship a model that serves nobody. Each dropped id
	// already carries its own gate-failure finding (surfaced as a note); this
	// just makes the exclusion match what the wizard reported.
	chosen = dropUnserveable(chosen, rep, p)

	// Nothing left to serve. Don't prompt for pricing or invent a default —
	// leave the plan model-less and price-less so validatePlan raises the
	// actionable "empty catalog" error rather than emitting a config that
	// loads and advertises nobody.
	if len(chosen) == 0 {
		p.printf("\nNo serveable models remain. Declare a source for a dropped model, or point at a backend serving an identifiable model, then re-run.\n")
		return f.margin
	}

	// Re-price the SELECTED models from the gateway's own per-endpoint rate
	// cards, before choosePricingMode inspects UpstreamCost. Here rather than in
	// Interrogate because it costs one request per model: the catalog is
	// hundreds of entries, the selection is a handful.
	applyGatewayPricing(gw, p, plan, rep, chosen)

	selfHosted := rep.Runtime.SelfHosted()
	margin := f.margin
	pricingMode := choosePricingMode(p, rep, chosen, selfHosted)

	if pricingMode == pricingPerModel && margin < 0 {
		margin = p.askFloat("Margin to add to upstream list prices (percent)", 10)
	}
	if pricingMode == pricingDefault {
		plan.DefaultPricing = askDefaultPricing(p, plan.DefaultPricing)
	}

	for _, id := range chosen {
		m := rep.Model(id)
		if m == nil {
			p.printf("  skipping %q — not advertised by the backend\n", id)
			continue
		}
		pm := modelFromReport(*m)
		// An operator's own declared reasoning block survives a re-run, the same
		// way their pricing does — the wizard used to overwrite it with the fresh
		// probe result, so a hand-trimmed allowed_efforts lasted exactly until the
		// next `init --from`.
		if declared := existingReasoning(prior, id); declared != nil {
			probed := pm.contextReasoning()
			merged, note := mergeReasoning(probed, declared, m.EffortsRefused)
			pm.setContextReasoning(merged)
			if note != "" {
				plan.Notes = append(plan.Notes, id+": "+note)
			}
			// Keep the "# capabilities from:" breadcrumb truthful. Only when the
			// merge actually changed the answer — a declared block that agrees
			// with the probe supplied nothing the probe didn't.
			if !sameReasoning(merged, probed) {
				pm.Why = withConfigOrigin(pm.Why)
			}
		}
		// An operator's own declared rate always survives a re-run.
		fromCatalog := false
		if existing := existingPricing(prior, id); existing != nil {
			pm.Pricing = existing
		} else {
			switch pricingMode {
			case pricingPerModel:
				pm.Pricing = applyMargin(m.UpstreamCost, margin)
				fromCatalog = true
			case pricingFree:
				pm.Pricing = &planPricing{}
			case pricingDefault:
				pm.Pricing = nil // inherits default_pricing
			}
		}
		// A cache_read_rate is inert unless the backend reports cached tokens —
		// drop both the base and the long-context tier's cache-read when it doesn't.
		if pm.Pricing != nil && m.CachedTokens != nil && !*m.CachedTokens {
			dropped := false
			if pm.Pricing.CacheRead != nil {
				pm.Pricing.CacheRead = nil
				dropped = true
			}
			if pm.Pricing.LongContext != nil && pm.Pricing.LongContext.CacheRead != nil {
				pm.Pricing.LongContext.CacheRead = nil
				dropped = true
			}
			if dropped {
				plan.Notes = append(plan.Notes,
					fmt.Sprintf("%s: cache_read_rate omitted — this backend reports no cached-token count, so a discount would never apply.", id))
			}
		}
		// The catalog's long-context tier is hand-curated upstream and can go
		// stale independently of the base rates it was derived from. Cached
		// reads becoming a *relatively* smaller discount above the threshold is
		// the signature of that drift, so say so rather than silently pricing
		// off it. Only meaningful when the rate came from the catalog this run
		// and actually survived into the file.
		if fromCatalog && pm.Pricing != nil && pm.Pricing.LongContext != nil &&
			pm.Pricing.LongContext.CacheRead != nil && suspectLongContextCacheDiscount(m.UpstreamCost) {
			// WARN, not informational: this one is priced money, and an operator
			// who skims past it serves cached long-context reads at a rate the
			// upstream tier may not support.
			plan.Notes = append(plan.Notes, fmt.Sprintf(
				"WARN: %s: long_context.cache_read_rate (%g) is a smaller discount off long_context.input_rate (%g) than cache_read_rate is off input_rate — the catalog's long-context tier may be stale. Check the provider's price page before serving.",
				id, *pm.Pricing.LongContext.CacheRead, pm.Pricing.LongContext.Input))
		}
		// A tier whose threshold is at or above the model's own context window can
		// never fire — reserve clamps input_count to context_window minus
		// max_output_count, so the clamped count is always strictly below the
		// window. The catalog produces exactly this when its hand-curated tier
		// outlives the `limit.context` it was written against (models.dev serves
		// grok-4.5 with a 200000 context AND a 200000 threshold). Emitting it would
		// write a config the node refuses to load, so drop the tier and say why:
		// the operator can restore it once they know the model's real maximum.
		// pm.Context is nil when the report carried no context data at all
		// (modelFromReport drops an empty block), so it must be nil-checked before
		// the window read.
		if pm.Pricing != nil && pm.Pricing.LongContext != nil &&
			pm.Context != nil && pm.Context.ContextWindow > 0 &&
			pm.Pricing.LongContext.ThresholdTokens >= pm.Context.ContextWindow {
			plan.Notes = append(plan.Notes, fmt.Sprintf(
				"%s: long_context omitted — the catalog's threshold (%d) is not below the model's context window (%d), so the surcharge could never apply. If the model really accepts longer prompts, raise context_window and add the long_context block by hand.",
				id, pm.Pricing.LongContext.ThresholdTokens, pm.Context.ContextWindow))
			pm.Pricing.LongContext = nil
		}
		plan.Models = append(plan.Models, pm)
	}

	// Every model needs a rate: its own, or an inherited default. (Only chat
	// models are in plan.Models here — askImageModels runs after this.)
	if plan.DefaultPricing == nil {
		for i := range plan.Models {
			if plan.Models[i].Pricing == nil {
				p.printf("\nNo catalog price was found for some models, and there is no default.\n")
				plan.DefaultPricing = askDefaultPricing(p, nil)
				break
			}
		}
	}
	return margin
}

// dropUnserveable removes ids the node couldn't serve from the serve set,
// warning per id: an embedding model (no /v1/embeddings route), one that is
// structurally unservable (async batch endpoint, meta-router with no quotable
// price, image-generation model), or one the always-on provenance gate would
// reject (no checkable identity). Applied to every path, including an explicit
// --models selection, so the generated catalog never contains an entry that
// serves nobody. A model unknown to the backend is left in place —
// modelFromReport's caller reports that separately.
//
// It allocates rather than filtering in place. `chosen[:0]` reuses the caller's
// backing array, which is the SAME array as the candidate slice the picker was
// built from, so filtering in place rewrites the candidate list as a side
// effect. That was invisible while nothing read those slices afterwards; a
// picker that keeps its candidate list alive to re-filter would silently see it
// corrupted.
func dropUnserveable(chosen []string, rep *probe.Report, p *prompter) []string {
	out := make([]string, 0, len(chosen))
	for _, id := range chosen {
		m := rep.Model(id)
		switch {
		case m != nil && m.Embedding:
			p.printf("  excluding %q — embedding model; this node serves chat and image, not embeddings\n", id)
		case m != nil && m.Incompatible:
			p.printf("  excluding %q — %s\n", id, m.IncompatibleReason)
		case m != nil && m.ImageModel:
			p.printf("  excluding %q — image-generation model; offered separately, not as a chat model\n", id)
		case m != nil && m.Provenance == probe.ProvenanceFails:
			p.printf("  excluding %q — no checkable identity; the provenance gate would drop it (declare a source to serve it)\n", id)
		default:
			out = append(out, id)
		}
	}
	return out
}

// pricingMode is how the wizard fills in rates.
type pricingMode int

const (
	// pricingPerModel derives each model's rate from the catalog's upstream
	// list price plus a margin. Only offered when the catalog actually
	// matched something.
	pricingPerModel pricingMode = iota
	// pricingDefault sets one zs.default_pricing every model inherits.
	pricingDefault
	// pricingFree serves everything at zero — the explicit free-model shape,
	// which never inherits the default.
	pricingFree
)

// choosePricingMode asks how to price, offering the catalog-derived option
// only when the catalog produced a list price to derive from.
func choosePricingMode(p *prompter, rep *probe.Report, chosen []string, selfHosted bool) pricingMode {
	priced := 0
	for _, id := range chosen {
		if m := rep.Model(id); m != nil && m.UpstreamCost != nil {
			priced++
		}
	}

	p.printf("\nRates are USD per 1,000,000 tokens and are NET of the protocol fee —\n")
	p.printf("what you receive. The fee is added on top and paid by the payer, so do\n")
	p.printf("not inflate rates to absorb it.\n\n")

	if priced == 0 {
		p.printf("No list prices matched in the models.dev catalog.\n")
		options := []string{
			"One default rate for every model (zs.default_pricing)",
			"Free — serve at zero cost",
		}
		if p.choose("How should these models be priced?", options, 0) == 1 {
			return pricingFree
		}
		return pricingDefault
	}

	reference := "your upstream's list price"
	if selfHosted {
		// A self-hosted operator pays for GPUs, not per token — the catalog
		// number is a market comparison, not a cost floor.
		reference = "the market rate for the same model elsewhere"
	}
	options := []string{
		fmt.Sprintf("Per-model, derived from %s plus a margin (%d/%d matched)", reference, priced, len(chosen)),
		"One default rate for every model (zs.default_pricing)",
		"Free — serve at zero cost",
	}
	switch p.choose("How should these models be priced?", options, 0) {
	case 1:
		return pricingDefault
	case 2:
		return pricingFree
	default:
		return pricingPerModel
	}
}

// askDefaultPricing prompts for the single inherited rate pair.
func askDefaultPricing(p *prompter, def *planPricing) *planPricing {
	in, out := 0.15, 0.60
	if def != nil {
		in, out = def.Input, def.Output
	}
	dp := &planPricing{
		Input:  p.askFloat("  default input rate (USD per 1M tokens)", in),
		Output: p.askFloat("  default output rate (USD per 1M tokens)", out),
	}
	// Carry forward the rates the wizard does NOT prompt for. The prompt covers
	// input/output only, so anything else on the prior block has to be copied or a
	// --from re-run silently deletes it — and for the long-context tier that is a
	// money bug, not a cosmetic one: the operator keeps paying the upstream's
	// surcharge while quietly reverting to base billing above the threshold.
	if def != nil && def.CacheRead != nil {
		cr := *def.CacheRead
		dp.CacheRead = &cr
	}
	if def != nil && def.LongContext != nil {
		lc := *def.LongContext
		if def.LongContext.CacheRead != nil {
			cr := *def.LongContext.CacheRead
			lc.CacheRead = &cr
		}
		dp.LongContext = &lc
	}
	return dp
}

// askServing collects the remaining node-local settings.
func askServing(f initFlags, p *prompter, plan *configPlan, prior *config.Config) {
	p.section("Serving")
	// --tee sets the listener and the ledger path to the compose's.
	if f.tee == "" {
		plan.Listen = p.ask("Public listen address", plan.Listen)
	}
	plan.PrivateListen = p.ask("Private listen address (/healthz, /metrics)", plan.PrivateListen)
	if !plan.RelayOnly {
		// Name the models that will ignore the answer. Without this the operator
		// lowers the global and the per-model overrides silently outrank it.
		if overridden := modelsWithOwnCapacity(plan); len(overridden) > 0 {
			p.printf("  (%s carry their own max_active_tickets and are not affected)\n",
				strings.Join(overridden, ", "))
		}
		// Where the default came from. Without it the operator sees a bare
		// number with nothing to distinguish "the backend told us this" from
		// "the wizard had to pick something".
		if plan.MaxActiveTicketsWhy != "" {
			p.printf("  (%s)\n", plan.MaxActiveTicketsWhy)
		}
		if n := int(p.askUint("Concurrent tickets per model", uint64(plan.MaxActiveTickets))); n != plan.MaxActiveTickets {
			// The derivation described the number they just replaced, so the
			// explanation goes with it — carrying it would have the generated
			// file attribute the operator's own answer to the backend.
			plan.MaxActiveTickets, plan.MaxActiveTicketsWhy = n, ""
			if plan.CapacityCeiling > 0 && n > plan.CapacityCeiling {
				// The one answer that costs someone other than the operator, so
				// it is said twice: once here, and once in the file, since the
				// prompt scrolls away and the config is what gets reviewed.
				warn := fmt.Sprintf("zs.max_active_tickets: %d is above the %d the backend says it will admit. The excess is admitted here and then stalls or is rejected upstream, with the payer's escrow already open — they are refunded in full, but they lose the round trip on a failure other callers' concurrency caused rather than anything they did.", n, plan.CapacityCeiling)
				p.printf("  %s\n", warn)
				plan.Notes = append(plan.Notes, warn)
			}
		}
		if f.tee == "" {
			plan.SettlementDBPath = p.ask("Settlement ledger path (durable SQLite)", plan.SettlementDBPath)
		}
		plan.BuiltinTools = p.confirm("Advertise the built-in tools (web search, web read, time)?", plan.BuiltinTools)
	}
	if f.tee == "" && (strings.HasPrefix(plan.Listen, "127.0.0.1:") || strings.HasPrefix(plan.Listen, "localhost:")) {
		plan.Notes = append(plan.Notes,
			"The public listener is bound to loopback — clients cannot reach this node. Bind all interfaces (0.0.0.0) before registering it on chain.")
	}
}

// install renders the outcome: stdout, a dry-run preview with a diff, or a
// real write with a backup.
func install(f initFlags, p *prompter, plan *configPlan, rendered []byte, stdout io.Writer) error {
	if f.out == "-" {
		// stdout IS the config here — anything else written to it would corrupt
		// the piped file. The header comments carry the findings.
		_, err := stdout.Write(rendered)
		return err
	}

	printFindings(p, plan.Notes, f.out)

	// Show what a re-run would change before touching anything.
	if existing, err := os.ReadFile(f.out); err == nil {
		if diff := diffText(existing, rendered); diff != "" {
			p.printf("\nChanges to %s (comments excluded):\n%s", f.out, diff)
		} else {
			p.printf("\nNo settings change in %s.\n", f.out)
		}
	}

	if f.dryRun {
		p.printf("\n--dry-run: nothing written. The generated config follows.\n\n")
		_, err := stdout.Write(rendered)
		return err
	}

	if _, err := os.Stat(f.out); err == nil {
		// In non-interactive mode confirm() takes the default (false), which
		// would silently skip and exit 0 — a scripted regen that reports success
		// while writing nothing. Require an explicit --yes there instead.
		if p.silent && !p.assumeYes {
			return fmt.Errorf("%s already exists; pass --yes to overwrite (a .bak copy is kept) or --config to write elsewhere", f.out)
		}
		if !p.confirm(fmt.Sprintf("\nOverwrite %s? (a .bak copy is kept)", f.out), false) {
			p.printf("Nothing written.\n")
			return nil
		}
	}

	backup, err := writeConfig(f.out, rendered)
	if err != nil {
		return err
	}
	p.printf("\nWrote %s", f.out)
	if backup != "" {
		p.printf(" (previous version saved to %s)", backup)
	}
	p.printf("\n\nNext:\n")
	if plan.HasLLM && requiresAPIKeyEnv(plan.Provider) && os.Getenv(plan.APIKeyEnv) == "" {
		p.printf("  export %s=...            # required by openai_passthrough; any placeholder\n", plan.APIKeyEnv)
		p.printf("                               # will do if your backend needs no authentication\n")
	}
	switch {
	case plan.SigningKeyLoaded:
		p.printf("  # the node's signing key loaded from this shell's ZS_MNEMONIC_URLS or *_MNEMONIC; keep it set\n")
		p.printf("  # wherever the node runs (a service or container too) — see %s\n", keystoreDocURL)
	case plan.Solana:
		p.printf("  export <NAME>_MNEMONIC=...   # the node's Solana signing key: a BIP-39 phrase, a solana-keygen\n")
		p.printf("                               # keypair file's JSON array, or a base58 secret key — see\n")
		p.printf("                               # %s#solana-keys\n", keystoreDocURL)
	default:
		p.printf("  export <NAME>_MNEMONIC=...   # the node's signing key — see %s\n", keystoreDocURL)
	}
	if plan.Solana && !plan.RelayOnly {
		p.printf("  zs-node fund-signer --config %s   # SOL for the node's fees (--airdrop on devnet or a local validator)\n", shellQuote(f.out))
	}
	p.printf("  zs-node --config %s\n", f.out)
	return nil
}

// noteSeverity splits a note into its severity label and body. Notes derived
// from probe findings carry one (Finding.String uppercases it); the ones the
// wizard writes itself don't, and read as informational.
func noteSeverity(note string) (string, string) {
	for _, sev := range []string{"ERROR", "WARN", "INFO"} {
		if body, ok := strings.CutPrefix(note, sev+": "); ok {
			return sev, body
		}
	}
	return "INFO", note
}

// printFindings echoes the run's notes to the terminal, worst first.
//
// The generated file's header carries the same list, but a wizard run that
// ends without showing them is how an operator misses that five of their
// models will be dropped by the provenance gate, or that a rate came off a
// stale price tier — the header is a comment block at the top of a long YAML
// file nobody re-opens. Printed in non-interactive runs too: a scripted regen
// silently dropping models is exactly the case that needs saying out loud.
func printFindings(p *prompter, notes []string, outPath string) {
	if len(notes) == 0 {
		return
	}
	grouped := map[string][]string{}
	for _, n := range notes {
		sev, body := noteSeverity(n)
		grouped[sev] = append(grouped[sev], body)
	}
	p.printf("\n\033[1mFindings\033[0m\n")
	for _, sev := range []string{"ERROR", "WARN", "INFO"} {
		if len(grouped[sev]) == 0 {
			continue
		}
		p.printf("\n")
		// "info" lowercased so the two severities that want an operator's
		// attention are the ones that read as shouting.
		label := sev
		if sev == "INFO" {
			label = "info"
		}
		for _, body := range grouped[sev] {
			// Finding.String puts the hint on its own indented line; the note
			// builder flattens that to fit a YAML comment. Restore the break —
			// the hint is the actionable half and gets lost mid-paragraph.
			summary, hint, hasHint := strings.Cut(body, " hint: ")
			p.printf("  %-5s  %s\n", label, summary)
			if hasHint {
				p.printf("         %s\n", hint)
			}
		}
	}
	p.printf("\n  All %d findings are repeated in the header of %s.\n", len(notes), outPath)
}

// writeReport emits the machine-readable interrogation result.
func writeReport(path string, rep *probe.Report, stdout io.Writer) error {
	data, err := rep.JSON()
	if err != nil {
		return fmt.Errorf("render report: %w", err)
	}
	data = append(data, '\n')
	if path == "-" {
		_, err := stdout.Write(data)
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write report %s: %w", path, err)
	}
	return nil
}

// splitCSV parses a comma-separated flag value, dropping empties.
func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}
