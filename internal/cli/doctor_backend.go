/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/selection"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/probe"
)

const (
	secBackend = "Backend"
	secModels  = "Models"
)

// checkBackend interrogates the live backend the config points at and compares
// what it does against what the config declares.
//
// The comparison is the reason this section exists. The probe results alone are
// what `zs-node init` already prints; what an operator can't get anywhere else
// is the disagreement — a model advertised as tool-capable whose backend
// rejects tools[] serves 4xx to every client that offers one, and nothing in
// the node's logs says so, because from the node's point of view it faithfully
// advertised what it was told to.
// `zdrClient` is nil in production; it exists so a test can pin the deferred
// coverage check below without reaching the public corpus URL.
func checkBackend(ctx context.Context, rep *doctorReport, cfg *config.Config, f doctorFlags, mode probe.Mode, tracer *probe.Tracer, p *prompter, zdrClient *http.Client) {
	checkBackendWith(ctx, rep, cfg, f, mode, tracer, p, zdrClient, probe.Interrogate)
}

// interrogateFn is probe.Interrogate's shape, injected so a test can observe the
// Target checkBackend hands it.
type interrogateFn func(context.Context, probe.Target, probe.Options, *slog.Logger) (*probe.Report, error)

// checkBackendWith is checkBackend with the probe call injected.
//
// It exists for the same reason checkZDRCoverageWith does, and for a sharper
// version of the same problem: checkBackend builds its own probe client, so no
// test can install a transport and read the outbound body, and every fixture in
// this package points at 127.0.0.1 or a closed port where nothing leaves the
// process and the dialect infers generic anyway.
//
// That left the Target's CONTENTS unobserved even after doctorProbeTarget was
// extracted to make them assertable — the helper had its own test while the call
// site could still be replaced with a bare `probe.Target{BaseURL: base, APIKey:
// apiKey}`, dropping the operator's privacy posture with the whole module green.
// A helper nothing is proven to call is not a seam, it is dead code with a test.
func checkBackendWith(ctx context.Context, rep *doctorReport, cfg *config.Config, f doctorFlags, mode probe.Mode, tracer *probe.Tracer, p *prompter, zdrClient *http.Client, interrogate interrogateFn) {
	// Registered FIRST — before even the skip check — and deferred so it survives
	// every early return below. It needs no backend at all, being one
	// unauthenticated GET of a public document, while `backendTarget` skips the
	// whole section for a relay-only, vertexai, unported-local, or IMAGE-ONLY
	// node. That last one is the case that bites: an image-only node with an
	// OpenRouter `image_llm.openai.base_url` has a real image route that
	// verifyZDRCoverage refuses to boot on, and the doctor would have said
	// nothing — a doctor passing where the daemon fails, the one outcome this
	// check exists to prevent. It still lands at the END of the section, which is
	// where it read on the success path.
	defer checkZDRCoverage(ctx, rep, cfg, zdrClient)

	base, skip := backendTarget(cfg, f)
	if skip != "" {
		rep.skip(secBackend, skip)
		return
	}

	mode = confirmProbeCost(ctx, mode, base, f, p)

	// The API key the DAEMON would use. loadConfig may have installed a
	// placeholder for an unset env var; sending that to a backend would draw a
	// 401 that means nothing, so probe unauthenticated instead — checkAPIKey
	// has already reported the missing key.
	apiKey := cfg.LLM.OpenAI.APIKey
	if apiKey == apiKeyPlaceholder {
		apiKey = ""
	}

	models := splitCSV(f.models)
	if len(models) == 0 {
		models = configuredChatModels(cfg)
	}

	cacheDir := ""
	if home, err := os.UserCacheDir(); err == nil {
		cacheDir = filepath.Join(home, "zs-node")
	}
	target := doctorProbeTarget(cfg, base, apiKey)
	report, err := interrogate(ctx,
		target,
		probe.Options{
			Mode:                  mode,
			Models:                models,
			Offline:               f.offline,
			CacheDir:              cacheDir,
			CatalogURL:            probe.DefaultCatalogURL,
			Tracer:                tracer,
			CompareResponsesPaths: mode == probe.ModeFull && !f.noAB,
			// checkResponsesRoutes asks the node's own boot set instead.
			SkipResponsesRoutes: true,
			ABModel:             f.abModel,
		},
		slog.New(slog.DiscardHandler))
	if err != nil {
		rep.fail(secBackend, "backend reachable", err.Error(), base)
		return
	}
	rep.Report = report
	rep.Responses = report.ResponsesPaths

	if report.Runtime == probe.RuntimeUnknown && len(report.Models) == 0 {
		rep.fail(secBackend, "backend reachable",
			"nothing at this URL answered like an OpenAI-compatible API. Check llm.openai.base_url (it is the API ROOT, usually ending /v1), the API key, and that the backend is running.",
			base)
		return
	}
	rep.ok(secBackend, "backend reachable", describeRuntime(report))

	if report.ResolvedBase != report.Target {
		rep.warn(secBackend, "base_url is the backend's real API root",
			fmt.Sprintf("the API answers at %s. Set llm.openai.base_url to that — the node does not go looking.", report.ResolvedBase),
			report.Target)
	} else {
		rep.ok(secBackend, "base_url is the backend's real API root")
	}

	checkProviderMatchesRuntime(rep, cfg, report)
	checkEndpoints(rep, report)
	checkResponsesRoutes(ctx, rep, cfg, mode, report, func(ctx context.Context, models []string) probe.RouteCheck {
		return probe.ResponsesRoutes(ctx, target, base, models)
	})
	checkModelCapabilities(rep, report)
	checkUpstreamHeaderGates(rep, cfg, base, report)
	checkResponsesPaths(rep, cfg, report)
	compareConfigToBackend(rep, cfg, report)
	checkRunnerSourcedProvenance(rep, cfg, report)
	if probe.IsOpenRouter(report.ResolvedBase) {
		checkUpstreamPricing(ctx, rep, cfg, report.ResolvedBase, models, zdrClient)
	}
	reportProbeFindings(rep, report)
}

// doctorProbeTarget builds the Target checkBackend interrogates with.
//
// Extracted from the call site purely so it can be asserted. checkBackend
// constructs its own probe client, so a test cannot inject a transport and read
// the outbound body — and every existing checkBackend fixture points at
// 127.0.0.1 or an unreachable port, where no request is made and the dialect
// would infer generic anyway. That left this Target's contents observed by
// nothing: the privacy flag was deletable, and hardcodable in either direction,
// with the whole module green.
//
// What it must carry is the operator's OWN posture. doctor sends prompt-shaped
// bodies to the same third party the serving path does, so probing with a
// constraint the node does not send — or without one it does — produces
// capability verdicts about a request that backend never receives. Both
// directions are wrong, and the enforcing direction is the one that leaks: an
// unconstrained body to an upstream the operator pinned.
func doctorProbeTarget(cfg *config.Config, base, apiKey string) probe.Target {
	return probe.Target{
		BaseURL:                base,
		APIKey:                 apiKey,
		AllowUpstreamRetention: cfg.LLM.PermitsUpstreamRetention(),
	}
}

// checkZDRCoverage runs the same coverage check the daemon runs at boot, so an
// operator meets a refusal here — where the next line tells them what to do —
// rather than at the next restart, where it is an exit code.
//
// It lives in the BACKEND section rather than the config one because it reaches
// the network, and the config section is offline by contract. It costs nothing
// beyond one unauthenticated GET: no tokens, no API key, no model loaded. It is
// therefore run even in passive mode, unlike everything else here — and, since
// it needs no backend, even when the backend is unreachable, which is why
// checkBackend defers it past its own early returns.
//
// The verdicts mirror the daemon's exactly, and must: a doctor that passed where
// the daemon fails is worse than no check. Only a definite absence is a FAIL;
// an unreadable corpus is a warn, since that is what the daemon does with it.
// `client` is nil in production — llm.VerifyOpenRouterZDRCoverage then builds one
// bounded by ZDRCoverageTimeout. It is a parameter so a test can drive this JOIN
// against a canned corpus: with only the injected-check suite below, the one line
// that reaches the real check could be replaced by `return nil` (or by a stub
// error, which lands on WARN) and nothing would fail. The daemon's twin,
// verifyZDRCoverage, takes the same parameter for the same reason.
func checkZDRCoverage(ctx context.Context, rep *doctorReport, cfg *config.Config, client *http.Client) {
	checkZDRCoverageWith(ctx, rep, cfg, func(ctx context.Context, models []string) error {
		return llm.VerifyOpenRouterZDRCoverage(ctx, client, models)
	})
}

// checkZDRCoverageWith is checkZDRCoverage with the network call injected, so
// the row-and-verdict mapping is testable. It has to be: every other doctor
// fixture points at an httptest server, i.e. 127.0.0.1, which infers the generic
// dialect — so this whole section is structurally unreachable from them and
// reads as covered while never executing.
func checkZDRCoverageWith(ctx context.Context, rep *doctorReport, cfg *config.Config, check func(context.Context, []string) error) {
	for _, r := range []struct {
		label   string
		enabled bool
		models  []string
	}{
		{"every text model has an OpenRouter ZDR endpoint", cfg.LLM.EnforcesUpstreamPrivacy(), declaredTextModelIDs(cfg)},
		{"every image model has an OpenRouter ZDR endpoint", cfg.ImageLLM.EnforcesUpstreamPrivacy(), cfg.Zs.ImageModelIDs()},
	} {
		if !r.enabled || len(r.models) == 0 {
			continue
		}
		checkCtx, cancel := context.WithTimeout(ctx, llm.ZDRCoverageTimeout)
		err := check(checkCtx, r.models)
		cancel()

		switch {
		case err == nil:
			rep.ok(secBackend, r.label)
		case errors.Is(err, llm.ErrNoZDREndpoint):
			rep.fail(secBackend, r.label,
				"this node pins zero data retention on every OpenRouter request, so a model with no ZDR endpoint cannot be routed at all — the node will REFUSE TO START. Drop the model, or serve it from another upstream. `:free` variants are the usual cause.",
				err.Error())
		default:
			rep.warn(secBackend, r.label,
				"OpenRouter's public ZDR endpoint listing could not be read, so coverage is unknown. The daemon treats this the same way — it warns and starts, since every request still pins the constraints.",
				err.Error())
		}
	}
}

// declaredTextModelIDs lists the operator's non-image model ids, the twin of the
// daemon's own split. Kept beside its caller rather than shared with main.go:
// the two packages do not import each other, and a third copy of a two-line
// filter is cheaper than the coupling.
func declaredTextModelIDs(cfg *config.Config) []string {
	var out []string
	for id := range cfg.Zs.Models {
		if !cfg.Zs.IsImageModel(id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// checkUpstreamHeaderGates reaches, for each declared text model, the verdict
// the daemon's response-header gates (llm.HeaderRefusal) reach on the probe's
// own plain completion. Boot probes every declared model and refuses to start
// on either refusal (a timeout stops it early, leaving the rest to the
// per-request check), so one model fails the row.
//
// It reads the probed backend, so it runs only when that backend is xAI: a
// --base-url pointing elsewhere sends none of these headers, and its silence
// would read as a missing ZDR confirmation.
func checkUpstreamHeaderGates(rep *doctorReport, cfg *config.Config, base string, r *probe.Report) {
	if inject.InferDialect(base) != inject.DialectXAI {
		return
	}
	models := declaredTextModelIDs(cfg)
	gates := []struct {
		label, hint                string
		on, requireZDR, refuseMark bool
	}{
		{
			label:      "xAI confirms zero data retention for every model",
			hint:       "the node refuses any xAI response without x-zero-data-retention: true, and refuses to start on one. Enable zero data retention for the team in the xAI console.",
			on:         cfg.LLM.RequiresZeroDataRetention(),
			requireZDR: true,
		},
		{
			label:      "xAI output watermarking is off for every model",
			hint:       "the node refuses any response marked x-watermark: true, and refuses to start on one. Turn watermarking off for these models in the xAI console (Team settings → Model output watermarking). A model xAI locks on can't be served; remove it from zs.models.",
			on:         cfg.LLM.RefusesWatermarkedOutput(),
			refuseMark: true,
		},
	}
	for _, g := range gates {
		if !g.on || len(models) == 0 {
			continue
		}
		var refused, unchecked []string
		for _, id := range models {
			m := r.Model(id)
			switch {
			case m == nil || m.ChatResponseHeader == nil:
				unchecked = append(unchecked, id)
			case llm.HeaderRefusal(g.requireZDR, g.refuseMark, m.ChatResponseHeader) != nil:
				refused = append(refused, id)
			}
		}
		var detail []string
		if len(refused) > 0 {
			detail = append(detail, "refused: "+strings.Join(refused, ", "))
		}
		if len(unchecked) > 0 {
			detail = append(detail, "not checked: "+strings.Join(unchecked, ", "))
		}
		switch {
		case len(refused) > 0:
			rep.fail(secBackend, g.label, g.hint, detail...)
		case len(unchecked) > 0:
			rep.warn(secBackend, g.label,
				"doctor reads this from each model's test completion, which was not sent or did not succeed for these models: a passive run, --models, a failed probe, or a model id the backend's /v1/models does not list. The node checks every declared model when it starts and refuses to start on a refusal.",
				detail...)
		default:
			rep.ok(secBackend, g.label, fmt.Sprintf("%d models checked", len(models)))
		}
	}
}

// checkProviderMatchesRuntime reports an llm.provider that doesn't match what
// the backend actually is.
//
// For most runtimes naming the wrong one costs metadata: a vLLM reached as
// openai_passthrough serves fine, it just publishes less. For a runtime whose
// model ids carry no identity of their own it costs the entire catalog — a Kronk
// under openai_passthrough loads every model, advertises none, and says so only
// in a startup WARN. That asymmetry is why this is a check and not a note: the
// runtime's own provider is the only one that supplies the source those ids need.
//
// Only a mismatch that changes behavior is reported. The fingerprint is silent
// (RuntimeUnknown) against plenty of legitimate backends, and several distinct
// runtimes correctly map to openai_passthrough, so this compares the resolved
// PROVIDER, never the runtime name.
func checkProviderMatchesRuntime(rep *doctorReport, cfg *config.Config, r *probe.Report) {
	const label = "llm.provider matches the backend"
	// An unfingerprintable backend is not a mismatch — say that rather than
	// claiming a match nothing verified.
	if r.Runtime == probe.RuntimeUnknown {
		rep.ok(secBackend, label, cfg.LLM.Provider+" (backend runtime not identified — nothing to compare)")
		return
	}
	want := r.Runtime.Provider()
	if want == cfg.LLM.Provider {
		rep.ok(secBackend, label, cfg.LLM.Provider)
		return
	}
	hint := fmt.Sprintf("this backend fingerprints as %s, whose provider is %q. Set llm.provider: %q — the current setting works but publishes less metadata.",
		r.Runtime, want, want)
	status := statusWarn
	if config.ProviderReportsModelSource(want) {
		// The runtime supplies the provenance source; naming another provider
		// throws it away and the identity gate then drops the whole catalog.
		hint = fmt.Sprintf("this backend fingerprints as %s. Set llm.provider: %q. Only that provider reads the backend's per-model source, and without it every id here fails the model identity gate — the node boots, serves nothing on /v1/models or /v1/zs/details, and says so once at startup.",
			r.Runtime, want)
		status = statusFail
	}
	rep.add(secBackend, check{Label: label, Status: status, Hint: hint,
		Detail: fmt.Sprintf("configured %s, backend is %s", orNone(cfg.LLM.Provider), want)})
}

// checkRunnerSourcedProvenance resolves what checkProvenance (config section,
// offline by contract) can only qualify: on a provider that reports its own
// source, which of the sourceless configured models the backend actually
// rescues.
//
// The config check has to hedge because config.GateDroppedModels is a superset
// there. Here the live answer is already in hand — the probe read the backend's
// per-model source in the same run — so name the models that are genuinely
// dropped and clear the rest instead of sending an operator to a running node's
// /v1/zs/details to find out.
func checkRunnerSourcedProvenance(rep *doctorReport, cfg *config.Config, r *probe.Report) {
	if cfg.Zs.RelayOnly || !config.ProviderReportsModelSource(cfg.LLM.Provider) {
		return
	}
	dropped := config.GateDroppedModels(&cfg.Zs)
	if len(dropped) == 0 {
		return // the config check already passed it outright
	}
	const label = "backend supplies the missing model sources"
	var stillDropped, rescued []string
	for _, id := range dropped {
		// Name what it resolved TO, not just that it resolved: the ref is the
		// cross-operator grouping key, and a wrong-looking one is worth seeing
		// here rather than after the node is live.
		if m := r.Model(id); m != nil && m.Source != "" {
			rescued = append(rescued, id+" → "+m.Source)
			continue
		}
		stillDropped = append(stillDropped, id)
	}
	if len(stillDropped) == 0 {
		rep.ok(secBackend, label,
			fmt.Sprintf("%d sourced by the backend: %s", len(rescued), strings.Join(rescued, ", ")))
		return
	}
	rep.fail(secBackend, label,
		`the backend names no source for these, so the model identity gate drops them: they load fine and are then silently withheld from /v1/models and /v1/zs/details. Add source: "hf:org/model" to each.`,
		fmt.Sprintf("%d unsourced: %s", len(stillDropped), strings.Join(stillDropped, ", ")))
}

// reportProbeFindings surfaces the probe's own findings in the doctor output.
//
// doctor runs the same probe suite the wizard does but used to discard
// everything it observed that wasn't a config-vs-backend mismatch — so a
// backend emitting its chain-of-thought into the visible content channel, or
// accepting reasoning_effort while ignoring it, produced a finding that went
// nowhere. Those are exactly the "your backend is doing something you should
// know about" signals an operator runs doctor to get.
//
// Only the long tail is surfaced. Most findings restate something the curated
// checks above already render as their own row — endpoint availability, tool
// acceptance, the base_url correction — and echoing those produced two and
// three lines of the same fact in different sections, at different severities
// ("ok  no native /v1/responses" beside "ok  false  native /v1/responses"), which
// reads as disagreement rather than emphasis. The structured checks own those
// subjects; this is for what has no row of its own.
//
// Severity maps straight through: an error the probe could not attribute to a
// specific config field is still a failure, and info stays informational.
func reportProbeFindings(rep *doctorReport, report *probe.Report) {
	for _, f := range report.Findings {
		if findingHasOwnRow(f.Summary) {
			continue
		}
		label := f.Summary
		if f.Model != "" {
			label = f.Model + ": " + f.Summary
		}
		hint := f.Hint
		if hint == "" {
			hint = f.Detail
		}
		switch f.Severity {
		case probe.SeverityError:
			rep.fail(secBackend, label, hint, f.Detail)
		case probe.SeverityWarn:
			rep.warn(secBackend, label, hint, f.Detail)
		default:
			rep.ok(secBackend, label, f.Detail)
		}
	}
}

// findingsWithOwnRow are probe findings whose subject a curated check already
// renders. Matched by prefix, since several carry a trailing detail.
//
// This list is coupling, and deliberately so: the alternative is fuzzy-matching
// finding text against emitted labels, which fails silently in both directions.
// When a check here stops rendering one of these, drop the entry so the finding
// becomes visible again rather than disappearing from both places.
var findingsWithOwnRow = []string{
	"no native /v1/responses",              // checkEndpoints + checkResponsesPaths
	"/v1/responses probe was inconclusive", // same
	"/v1/responses works but does not stream",
	"tool calls accepted but not emitted", // reportToolCallsEmitted
	"tool calls are emitted as text",      // same — the leak branch owns this row
	"backend rejected tool calling",
	"tools accepted only with tool_choice",
	`tool_choice: "required" is accepted but not honored`, // compareToolUse + forcedChoiceNote
	"base_url corrected",                                  // "base_url is the backend's real API root"
	"streaming request returned no usage",
	"chat probe got no answer",                            // checkModelCapabilities' chatProbeGap row
	"chat probe failed after this same model had already", // same
}

func findingHasOwnRow(summary string) bool {
	for _, covered := range findingsWithOwnRow {
		if strings.HasPrefix(summary, covered) {
			return true
		}
	}
	return false
}

// backendTarget resolves what to probe, or returns why there is nothing to
// probe. Each skip is a legitimate configuration, not a fault.
func backendTarget(cfg *config.Config, f doctorFlags) (base, skip string) {
	if f.baseURL != "" {
		return f.baseURL, ""
	}
	switch {
	case cfg.Zs.RelayOnly:
		return "", "zs.relay_only is set — a relay forwards traffic and serves no inference, so there is no backend to check"
	case cfg.LLM.Provider == "":
		return "", "no llm.provider configured (image-only node) — there is no chat backend to check"
	case cfg.TEE.UpstreamAttestation.Protocol == config.TEEUpstreamProtocolTinfoilGatewayV1:
		// The probe would send its requests unsealed, to a gateway that
		// carries only sealed prompts, so its verdicts would describe
		// requests the daemon never sends.
		return "", "the backend is Tinfoil's inference gateway, which the daemon reaches only through prompts sealed to the enclaves the Upstream attestation section appraises; the boot's usage and Responses probes run through that sealing, so start the node to check the route"
	case cfg.LLM.Provider == "vertexai":
		return "", "llm.provider: vertexai authenticates with Application Default Credentials rather than a bearer token, and publishes no /v1/models — its catalog is operator-declared and can't be interrogated"
	case cfg.LLM.Provider == "local":
		if cfg.LLM.Local.Port == 0 {
			return "", "llm.provider: local supervises its own llama-server, which only runs inside the daemon. Start the node and re-run with --base-url pointing at it"
		}
		return fmt.Sprintf("http://127.0.0.1:%d/v1", cfg.LLM.Local.Port), ""
	}
	return cfg.LLM.OpenAI.BaseURL, ""
}

// confirmProbeCost keeps the exam from silently spending money. Local backends
// are free, so they run without asking.
//
// A non-interactive shell downgrades to passive rather than exiting: the config
// and chain sections are worth having even when the live probe is declined, and
// an exam that refuses to run at all in CI is one nobody puts in CI. What the
// downgrade costs is only the rows whose evidence IS an inference request —
// every comparison the backend's own metadata can answer still runs, so a CI
// job that lands here still gets a verdict rather than a silent pass.
func confirmProbeCost(ctx context.Context, mode probe.Mode, base string, f doctorFlags, p *prompter) probe.Mode {
	if mode != probe.ModeFull || f.assumeYes || probe.IsLocalTarget(ctx, base) {
		return mode
	}
	if !p.interactive() {
		p.printf("\n%s is not a local address and this is not an interactive shell.\n", base)
		p.printf("Falling back to the backend's own metadata — the capability probes are skipped,\n")
		p.printf("the rest of the exam still runs. Pass --yes to run the full probe.\n")
		return probe.ModePassive
	}
	p.printf("\n%s is not a local address. A full exam sends a few dozen very small\n", base)
	p.printf("requests per model (1-256 output tokens each), which costs money on a\n")
	p.printf("metered backend.\n")
	if p.confirm("Run the full probe?", true) {
		return mode
	}
	p.printf("  falling back to the backend's own metadata; the rest of the exam still runs\n")
	return probe.ModePassive
}

func describeRuntime(r *probe.Report) string {
	out := string(r.Runtime)
	if r.Version != "" {
		out += " " + r.Version
	}
	if r.Provider != "" {
		out += fmt.Sprintf("  (llm.provider: %s)", r.Provider)
	}
	return out
}

// checkEndpoints reports the HTTP surfaces, and in particular predicts the
// node's startup usage gate — the one boot failure whose cause is completely
// opaque from the error message.
func checkEndpoints(rep *doctorReport, r *probe.Report) {
	if !r.Endpoints.ChatCompletions.Probed {
		return
	}
	rep.verdict(secBackend, "POST /chat/completions", r.Endpoints.ChatCompletions.OK,
		"the node serves every prompt through this endpoint — nothing works until it does.",
		endpointDetail(r.Endpoints.ChatCompletions))
	if !r.Endpoints.ChatCompletions.OK {
		return
	}

	if r.Endpoints.ChatStream.Probed {
		rep.verdict(secBackend, "POST /chat/completions (stream)", r.Endpoints.ChatStream.OK,
			"clients that stream — which is most of them — fail against this backend.",
			endpointDetail(r.Endpoints.ChatStream))
	}

	// The startup gate. llm.VerifyUsageReporting runs one real streaming
	// inference at boot and os.Exit(1)s when no usable usage chunk comes back,
	// because the node bills streaming work from that chunk. Predicting it here
	// turns a cryptic boot failure into a checklist line.
	switch {
	case r.Endpoints.StreamOptionsAccepted != nil && !*r.Endpoints.StreamOptionsAccepted:
		rep.fail(secBackend, "streaming reports usage",
			"the backend rejected stream_options.include_usage. The node forces that field to get authoritative token counts and REFUSES TO START without it — this backend fails the startup usage probe.",
			"(stream_options rejected)")
	case r.Endpoints.StreamUsage != nil && !*r.Endpoints.StreamUsage:
		rep.fail(secBackend, "streaming reports usage",
			"the backend accepted stream_options.include_usage but sent no usage chunk. The node bills streaming work from it and REFUSES TO START without it — this backend fails the startup usage probe.",
			"(no usage chunk)")
	case r.Endpoints.StreamUsage != nil:
		// Deliberately NOT "the startup gate would pass". This row is probed
		// with max_tokens:1; the gate sends no cap and runs a full generation
		// against llm.UsageProbeTimeout. A reasoning model that answers "ping"
		// with several hundred tokens on a slow first pass fails the gate with
		// this row green, so the row states its evidence instead of promising
		// an outcome it cannot observe. See probe.Endpoints.StreamUsage.
		rep.ok(secBackend, "streaming reports usage",
			"(usage chunk present on a 1-token stream; the startup gate additionally runs an uncapped generation on a deadline)")
	}

	if r.Endpoints.Responses.Probed {
		if r.Endpoints.Responses.OK {
			rep.ok(secBackend, "native POST /responses", endpointDetail(r.Endpoints.Responses))
		} else {
			// Not a fault: this is exactly what translate_responses_to_chat is
			// for. The A/B below decides which setting to use.
			rep.ok(secBackend, "native POST /responses",
				fmt.Sprintf("no (%s) — the node can emulate it", endpointDetail(r.Endpoints.Responses)))
		}
	}
}

func endpointDetail(e probe.EndpointResult) string {
	switch {
	case !e.Probed:
		return ""
	case e.OK:
		return e.Latency
	case e.Status != 0:
		return fmt.Sprintf("HTTP %d", e.Status)
	default:
		return e.Err
	}
}

// checkModelCapabilities reports what each probed model actually does. The
// accepted-vs-emitted and emitted-vs-knob splits are reported separately on
// purpose — collapsing either one is what produced the false negatives this
// command exists to make visible.
//
// There is deliberately no probe-mode gate here. Half of these rows read data
// the ACTIVE probe never touches — sizing comes from the runner or models.dev,
// populated by discoverModels/applyCatalog, which run in every mode — so gating
// the whole table on ModeFull withheld a passive run's most useful rows and
// printed nothing in their place. Each row states its own evidence requirement
// instead — and that is the ONLY place a row's evidence is stated. There was a
// second copy, hasCapabilityRows, asking the same union once up front so a model
// with nothing to report wouldn't get a bare synthetic header row; when the
// header row went away that predicate had no job left but could still drift out
// of step with the rows below and silently drop one. A model that satisfies none
// of the row guards now simply emits nothing, which is what the predicate was
// computing anyway.
//
// Note the shape this leaves: rep.forModel allocates no row, so a model reaches
// the end of the loop body having added nothing, and render draws a heading only
// from a row that names it. Don't reintroduce a "does this model have anything
// to say" pre-check — asking it means writing the row conditions down twice.
func checkModelCapabilities(rep *doctorReport, r *probe.Report) {
	for i := range r.Models {
		m := &r.Models[i]
		if m.Embedding || m.ImageModel || m.Unsupported {
			continue
		}
		mc := rep.forModel(secModels, m.ID)

		// A model whose plain completion never landed has no capability rows to
		// draw, and every ACTIVE-probe row below is guarded on evidence it
		// therefore doesn't have — so without this the model contributes nothing
		// and reads exactly like one that was never probed. When it was the only
		// target, the table went further and said so: "no chat models were
		// probed", for a run that probed it and got a wedged backend.
		//
		// The `continue` is load-bearing, not tidiness: the sizing rows are NOT
		// active-probe rows. Discovery reads the context window and output cap
		// off /v1/models — a metadata endpoint that keeps answering while
		// inference is wedged — so without it a dead model renders
		// "context window 4096 (from runner)" beside the gap warning and reads
		// as healthy, which is the whole thing this row exists to prevent.
		// Pinned by TestDoctor_ChatProbeGapIsNotSilence's one-row assertion,
		// whose fixture carries runner-sourced sizing for exactly that reason.
		if why := chatProbeGap(m); why != "" {
			mc.warn("chat completions",
				"the plain-completion probe never got a usable answer, so no capability was recorded for this model — "+
					"UNKNOWN, not absent. Check the backend's logs and re-run, or inspect the model.basic step with --trace.",
				why)
			continue
		}

		switch {
		case m.ToolsAccepted != nil:
			mc.verdict("tools accepted", *m.ToolsAccepted,
				"clients offering tools[] get a 4xx from this backend. "+toolHint(r.Runtime),
				forcedChoiceNote(m))
		case m.ToolUseUndetermined != "":
			// The probe withheld a verdict on purpose — an untrustworthy response
			// must not become tool_use: false. But withholding it silently leaves
			// no row at all, which reads as "not probed", and the Responses A/B
			// then skips itself downstream with no visible cause. Say so instead.
			mc.warn("tools accepted",
				"the probe got no answer it could trust, so nothing was recorded — tool support here is UNKNOWN, not absent, "+
					"and the translate_responses_to_chat comparison is skipped as a result. "+
					"Re-run, or inspect the tool_use.auto step with --trace.",
				"(undetermined: "+m.ToolUseUndetermined+")")
		}
		reportToolCallsEmitted(mc, m, r.Runtime)
		if m.ReasoningEmitted != nil {
			mc.ok("reasoning emitted", "("+yesNo(*m.ReasoningEmitted)+")")
		}
		if m.ReasoningEffortAccepted != nil {
			if *m.ReasoningEffortAccepted {
				mc.ok("reasoning_effort accepted", effortList(m))
			} else {
				mc.ok("reasoning_effort accepted",
					"no — the knob is unavailable here (independent of whether the model reasons)")
			}
		}
		if m.MaxInputImages > 0 {
			mc.ok("image input accepted", fmt.Sprintf("cap %d image(s)/prompt", m.MaxInputImages))
		}
		if m.CachedTokens != nil && *m.CachedTokens {
			mc.ok("cached-token reporting", "(cache_read_rate would apply)")
		}
		// Sizing is the operator's most consequential per-model declaration and
		// was the one thing this table never showed — leaving "what ceiling am I
		// actually advertising" answerable only by reading the YAML.
		if m.ContextWindow > 0 {
			mc.ok("context window",
				fmt.Sprintf("%d (from %s)", m.ContextWindow, m.Origins["context_window"]))
		}
		if m.MaxOutputTokens > 0 {
			mc.ok("max output tokens",
				fmt.Sprintf("%d (from %s)", m.MaxOutputTokens, m.Origins["max_output_tokens"]))
		}
		if m.RejectsMaxTokens != nil && *m.RejectsMaxTokens {
			mc.ok("request shape",
				"rejects max_tokens (OpenAI reasoning-model shape) — the node never sends it, so this is informational")
		}
	}
	if len(rep.at(secModels).Checks) == 0 {
		rep.skip(secModels, "no chat models were probed")
	}
}

// chatProbeGap renders why a model reached the capability table with nothing to
// report, or "" when its plain completion answered. The two shapes stay apart in
// the detail because the operator's next step differs: a status came from a
// backend that read the request, a dropped connection did not.
//
// Only models the probe DECLINED to rule on arrive here. One it did rule on is
// marked Embedding and never enters the loop.
func chatProbeGap(m *probe.Model) string {
	switch {
	case m.ChatProbeNoAnswer != "":
		return "(no answer: " + m.ChatProbeNoAnswer + ")"
	case m.ChatProbeFailed != "":
		return "(failed: " + m.ChatProbeFailed + ")"
	}
	return ""
}

// reportToolCallsEmitted renders the emission row, splitting by what the probe
// actually established rather than warning about a tool-call parser on the
// strength of one synthetic request.
//
// "the auto probe got no tool_calls back" is an observation about a single
// prompt — the same conflation of a request-level result with a capability
// verdict that produced this command's earlier false negatives. Three states
// hide behind it and only one is a defect, so each gets its own verdict:
//
//   - markup leaked → CONCLUSIVE. The model asked for the tool and this
//     deployment didn't parse it. This is the row that earns the parser hint.
//   - tool_choice:"required" forced a call → DISPROVED. The backend emits
//     structured calls; the auto leg was the model declining an echo tool.
//   - "required" was accepted and still honored nothing → suggestive, not
//     proof: two prompts, one of them forced, no structured call, no leak.
//   - anything else → one prompt, one refusal to use a synthetic tool. Not a
//     verdict, and it must not read as one: a model that answers the probe in
//     prose while every real tool fires correctly is the common case.
//
// A "required" leg that was REJECTED outright is not counter-evidence at all —
// it says the backend won't take the field, which its own row already reports —
// so it falls through to the last case rather than the third.
func reportToolCallsEmitted(mc modelChecks, m *probe.Model, rt probe.Runtime) {
	if m.ToolCallsEmitted != nil && *m.ToolCallsEmitted {
		mc.ok("tool calls emitted")
		return
	}
	if m.ToolsAccepted == nil || !*m.ToolsAccepted {
		return // not accepted at all — the acceptance row owns that
	}
	if m.ToolCallsEmitted == nil {
		// Truncated before any call. The verdict is correctly withheld, but say
		// so: silence here reads as "this was never probed", and it is also why
		// the Responses A/B runs with tool_choice:"auto" instead of "required".
		if m.ToolCallsUndetermined != "" {
			mc.ok("tool calls emitted",
				"(no verdict — "+m.ToolCallsUndetermined+"; the model may have been about to call)")
		}
		return
	}
	forcedIgnored := m.ForcedToolChoiceAccepted != nil && *m.ForcedToolChoiceAccepted &&
		m.ForcedToolChoice != nil && !*m.ForcedToolChoice
	switch {
	case m.ToolCallMarkupLeak != nil && *m.ToolCallMarkupLeak:
		mc.warn("tool calls emitted",
			"the model asked for the tool and the backend returned its raw markup as message content "+
				"instead of a structured tool_calls entry. Tools will not fire, and the markup reaches "+
				"clients as part of the answer. "+toolHint(rt),
			"(as text, not parsed)")
	case m.ForcedToolChoice != nil && *m.ForcedToolChoice:
		mc.ok("tool calls emitted",
			`(none on the "auto" probe — but tool_choice:"required" forced one, so the parser works)`)
	case forcedIgnored:
		mc.warn("tool calls emitted",
			`neither the "auto" probe nor tool_choice:"required" produced a structured tool_calls entry. `+
				"No raw markup leaked either, so this is not conclusive — but verify the runtime's "+
				"tool-call parser before advertising this model as tool-capable. "+toolHint(rt),
			"(none, forced or not)")
	default:
		mc.ok("tool calls emitted",
			"(none — the model answered the probe in prose rather than calling its echo tool; "+
				"one synthetic prompt is not a parser verdict)")
	}
}

func forcedChoiceNote(m *probe.Model) string {
	if m.ForcedToolChoice == nil || *m.ForcedToolChoice ||
		m.ToolsAccepted == nil || !*m.ToolsAccepted {
		return ""
	}
	// Accepted-and-ignored is a different failure from refused, and the more
	// dangerous one: the client gets no error to notice.
	if m.ForcedToolChoiceAccepted != nil && *m.ForcedToolChoiceAccepted {
		return `(via tool_choice:"auto"; "required" is accepted but ignored)`
	}
	return `(via tool_choice:"auto"; "required" is rejected)`
}

func effortList(m *probe.Model) string {
	if m.Reasoning == nil || len(m.Reasoning.AllowedEfforts) == 0 {
		return ""
	}
	return "(" + strings.Join(m.Reasoning.AllowedEfforts, ", ") + ")"
}

func toolHint(rt probe.Runtime) string {
	switch rt {
	case probe.RuntimeVLLM, probe.RuntimeSGLang:
		return "On vLLM/SGLang, enable it with --enable-auto-tool-choice and a --tool-call-parser matching the model's chat template."
	case probe.RuntimeLlamaCpp:
		return "llama-server needs --jinja with a chat template that declares tool support."
	case probe.RuntimeKronk:
		return "In Kronk, confirm the model's catalog entry advertises the tooling capability (GET /v1/kronk/catalog)."
	case probe.RuntimeOllama:
		return `In Ollama, the model's template must declare tool support (capabilities should include "tools").`
	default:
		return "Confirm the backend has tool calling enabled for this model."
	}
}

// askRoutes sends the boot check's per-model /v1/responses probe.
type askRoutes func(ctx context.Context, models []string) probe.RouteCheck

// checkResponsesRoutes runs the daemon's boot check (llm.VerifyResponsesRoutes)
// and fails where it refuses to start. It is the one row that does: the
// endpoint matrix reads a missing route as "the node can emulate it", and the
// A/B runs on one model and only in a full probe. So it asks boot's own set of
// models (responsesRouteModels in main), not the probe's targets, which leave
// out a declared model the backend does not list; it asks with boot's body,
// which costs no tokens, so in a passive probe too; and under boot's budget.
func checkResponsesRoutes(ctx context.Context, rep *doctorReport, cfg *config.Config, mode probe.Mode, r *probe.Report, ask askRoutes) {
	const label = "/v1/responses for every chat model"
	if cfg.LLM.TranslatesResponses() {
		return // boot sends no probe: the node serves the route itself
	}
	models := bootRouteModels(cfg, r)
	if len(models) == 0 {
		return
	}
	if mode == probe.ModeNone {
		rep.warn(secBackend, label, "not checked: --probe=none sends no requests, and the node refuses to start on a "+
			"model whose upstream answers 404/405/501 here. Re-run with --probe=passive, which asks without spending tokens.")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, llm.ResponsesRouteTimeout)
	defer cancel()
	check := ask(ctx, models)
	rep.Routes = &check

	switch {
	case len(check.Missing) == len(models):
		rep.fail(secBackend, label,
			"the upstream answers 404/405/501 for POST /responses, and the node refuses to start on that. Set "+
				"llm.openai.translate_responses_to_chat: true to emulate the route, or point llm at a backend that implements it.",
			strings.Join(check.Missing, ", "))
	case len(check.Missing) > 0:
		rep.fail(secBackend, label,
			"the upstream answers 404/405/501 for these models, and the node refuses to start on that. Set "+
				"llm.openai.translate_responses_to_chat: true to emulate the route for every model, or remove "+
				"these from zs.models to keep the native route for the rest.",
			strings.Join(check.Missing, ", "))
	case len(check.Inconclusive) == 0 && len(check.Unchecked) == 0:
		rep.ok(secBackend, label, fmt.Sprintf("the upstream serves it for each of the %d models the node checks at startup", len(models)))
	}
	if len(check.Inconclusive) > 0 {
		rep.warn(secBackend, label+": inconclusive",
			"these answered with something other than 404/405/501 or the expected 400, which says nothing about the "+
				"route. The node logs a warning for them and starts. Re-run for a verdict.",
			strings.Join(check.Inconclusive, ", "))
	}
	if len(check.Unchecked) > 0 {
		rep.warn(secBackend, label+": unchecked",
			fmt.Sprintf("not reached within the %s the node gives this check at startup, which skips them the same way.", llm.ResponsesRouteTimeout),
			strings.Join(check.Unchecked, ", "))
	}
}

// bootRouteModels is the model set the node's boot check asks: every declared
// text model, else the first model the backend lists. It mirrors
// responsesRouteModels in main, which falls back to a discovered model the
// same way.
func bootRouteModels(cfg *config.Config, r *probe.Report) []string {
	if ids := cfg.Zs.TextModelIDs(); len(ids) > 0 {
		return ids
	}
	ids := make([]string, 0, len(r.Models))
	for _, m := range r.Models {
		ids = append(ids, m.ID)
	}
	if len(ids) == 0 {
		return nil
	}
	return []string{slices.Min(ids)}
}

// routesMissing reports whether a model lacks the native route, by doctor's
// own boot-set check when it ran, else by the endpoint matrix's representative.
func routesMissing(rep *doctorReport, r *probe.Report) bool {
	if rep.Routes != nil {
		return len(rep.Routes.Missing) > 0
	}
	return len(r.Endpoints.ResponsesMissing) > 0
}

// checkResponsesPaths reports the A/B and whether the config agrees with it.
func checkResponsesPaths(rep *doctorReport, cfg *config.Config, r *probe.Report) {
	cmp := r.ResponsesPaths
	if cmp == nil {
		return
	}
	const label = "translate_responses_to_chat"
	rep.ok(secBackend, "  false  native /v1/responses", pathDetail(cmp.Native))
	rep.ok(secBackend, "  true   responses→chat translation", pathDetail(cmp.Translated))

	// Reasoning continuity is invisible to a 2xx check but decides whether a
	// reasoning model survives past the first tool round, so it is reported
	// even when both routes "work".
	for _, note := range cmp.ReasoningNotes() {
		rep.warn(secBackend, "reasoning continuity", note)
	}

	// The A/B ran on one model. With a model lacking the route, native is not a
	// choice, so neither a recommendation of native nor "no verdict, leave it"
	// is advice to judge the config by; checkResponsesRoutes has already said
	// what the node refuses.
	if routesMissing(rep, r) && (cmp.Recommend == nil || !*cmp.Recommend) {
		return
	}

	if cmp.Recommend == nil {
		// "Fix tool calling on the backend first" is an instruction, and it must
		// only be issued when something observed tool calling fail. A turn the
		// output cap cut short observed nothing.
		hint := "neither route completed a two-turn tool call, so there is no setting to recommend. Fix tool calling on the backend first — " + cmp.Reason
		if cmp.Inconclusive() {
			hint = "the comparison never reached a verdict, so there is no setting to recommend — and this is not evidence that tool calling is broken. " +
				"Leave llm.openai.translate_responses_to_chat as it is and re-run; " + cmp.Reason
		}
		rep.warn(secBackend, label, hint, "(inconclusive)")
		return
	}
	// On a provider whose upstream has no /v1/responses at all, the node
	// translates whatever the setting says, so there is nothing here for an
	// operator to change. A mismatch is rendered as a FAIL — an instruction —
	// and an instruction that cannot be followed is worse than no advice:
	// report what the node will actually do instead.
	if cfg.LLM.AlwaysTranslatesResponses() {
		detail := fmt.Sprintf("llm.provider: %s always emulates /v1/responses, so this setting has no effect here", cfg.LLM.Provider)
		if *cmp.Recommend {
			rep.ok(secBackend, label, "translation is what the probe recommends —", detail)
			return
		}
		rep.warn(secBackend, label,
			"the probe recommends the native route, but this provider cannot take it — its upstream serves no /v1/responses. "+
				"To use a backend that does, configure it as llm.provider: openai_passthrough. "+cmp.Reason,
			detail)
		return
	}

	current := cfg.LLM.OpenAI.ResolveTranslateResponsesToChat()
	if current == *cmp.Recommend {
		rep.ok(secBackend, label, fmt.Sprintf("%v — matches the probe", current))
		return
	}
	rep.mismatch(mismatch{
		Field:   "llm.openai." + label,
		Config:  fmt.Sprintf("%v", current),
		Backend: fmt.Sprintf("recommends %v", *cmp.Recommend),
		Status:  statusFail,
		Hint:    cmp.Reason,
	})
}

func pathDetail(p probe.PathResult) string {
	out := strings.ToUpper(string(p.Verdict))
	if p.Detail != "" {
		out += "  " + p.Detail
	}
	return out
}

// compareConfigToBackend is the headline: every place the config's declared
// capability disagrees with what the backend just did.
//
// The direction matters for severity. Over-declaring is a failure — the node
// advertises something clients will then be refused. Under-declaring is a
// warning: the node works, it just withholds a capability it has. The one
// exception is reasoning, where under-declaring silently disables the Responses
// tool loop's reasoning replay, so it is called out in both directions.
//
// Like checkModelCapabilities, this runs in every probe mode. Four of the
// comparisons below read data the active probe never produces —
// SuggestedMaxActiveTickets and MaxConcurrency come from the fingerprint and
// discovery, the two sizing figures from the runner or models.dev — and each
// one that DOES need active evidence says so in its own guard. Gating the whole
// function on ModeFull meant a run that downgraded to passive (confirmProbeCost
// does that silently on a metered backend in a non-interactive shell) computed
// no comparison at all and then reported "All checks passed."
func compareConfigToBackend(rep *doctorReport, cfg *config.Config, r *probe.Report) {
	advertised := map[string]bool{}
	for _, m := range r.Models {
		advertised[m.ID] = true
	}
	renames := prefixedIDCandidates(r)
	// Models with no declared output ceiling, reported as one collapsed row
	// after the loop rather than one long paragraph each.
	var missingCap []string
	capSuggestions := map[string]uint64{}

	compareGlobalCapacity(rep, cfg, r)

	for _, id := range configuredChatModels(cfg) {
		if !advertised[id] {
			reportUnadvertisedModel(rep, id, renames[id], r.Runtime)
			continue
		}
		m := r.Model(id)
		ctxCfg, hasCtx := cfg.Zs.ModelContextFor(id)
		// The sizing check runs even with no `context:` block at all — a missing
		// max_output_tokens is precisely what it is there to report, and the
		// no-block case is the most complete way to be missing it.
		compareWindows(rep, id, ctxCfg, m)
		// Likewise for the concurrency cap: max_active_tickets is a sibling of
		// `context:`, not a member of it, so a model with no context block at
		// all still has a cap worth checking — and that is exactly the config
		// the wizard writes when every capability came back unknown.
		compareCapacity(rep, id, cfg, m)
		if ctxCfg.MaxOutputTokens == 0 {
			missingCap = append(missingCap, id)
			capSuggestions[id] = missingOutputCapSuggestion(ctxCfg, m)
		}
		if !hasCtx {
			continue
		}
		compareToolUse(rep, id, ctxCfg, m, r.Runtime)
		compareReasoning(rep, id, ctxCfg, m)
		compareModalities(rep, id, ctxCfg, m)
	}
	reportMissingOutputCaps(rep, missingCap, capSuggestions)
	sortMismatches(rep)
}

// prefixedIDCandidates indexes the backend's ids by what they would look like
// with their leading segment removed, so a configured id that is one prefix
// short of a live one can be named as such instead of as a mystery.
//
// It cuts at the FIRST slash, not the last. Kronk canonicalized its ids in
// v1.31.4 by prepending the org, and it did that to profile ids too, so a
// config written against the old shape holds "Qwen3-8B-Q8_0" where the backend
// now says "unsloth/Qwen3-8B-Q8_0" AND "Qwen3-8B-Q8_0/AGENT" where it now says
// "unsloth/Qwen3-8B-Q8_0/AGENT". Cutting at the last slash finds the first and
// misses the second, which is the shape an operator is least likely to spot.
//
// The value is a slice because the mapping is not injective: two orgs can ship
// the same GGUF file name, and picking one of them for the operator would be a
// guess about which weights they meant.
func prefixedIDCandidates(r *probe.Report) map[string][]string {
	out := map[string][]string{}
	for _, m := range r.Models {
		_, rest, ok := strings.Cut(m.ID, "/")
		if !ok || rest == "" {
			continue
		}
		out[rest] = append(out[rest], m.ID)
	}
	for _, ids := range out {
		sort.Strings(ids)
	}
	return out
}

// reportUnadvertisedModel renders the "config declares it, the backend's list
// doesn't have it" row.
//
// Severity turns on whether the backend will actually SERVE the id, which is
// not the same question. Third-party gateways routinely ship incomplete
// discovery — that is why the node advertises every configured model regardless
// — so absence from a model list is normally a warning and nothing more.
//
// Kronk is the exception, and it is a hard one: from v1.31.4 it rejects a
// non-canonical id outright, so an operator who upgraded Kronk without renaming
// their zs.models keys serves NOTHING while every other check passes. That is a
// dead catalog rather than missing metadata, so it fails — the same line
// checkRunnerSourcedProvenance draws.
func reportUnadvertisedModel(rep *doctorReport, id string, candidates []string, rt probe.Runtime) {
	mm := mismatch{
		Model: id, Field: "model advertised by backend",
		Config: "declared", Backend: "not in /v1/models", Status: statusWarn,
		Hint: "the node advertises every configured model regardless, which is deliberate (third-party gateways ship incomplete discovery). Confirm the id is right if clients get 404s.",
	}
	if len(candidates) > 0 {
		mm.Backend = strings.Join(candidates, ", ")
		if rt == probe.RuntimeKronk {
			mm.Status = statusFail
			mm.Hint = kronkRenameHint(candidates)
		} else {
			mm.Hint = "the backend lists a longer id that ends with this one. If that is the same model, rename the zs.models key to match — the node forwards the configured id upstream verbatim. " + mm.Hint
		}
	}
	rep.mismatch(mm)
}

// kronkRenameHint names the edit rather than the symptom. Kronk v1.31.4
// canonicalized model ids to "provider/modelID" and rejects a bare one with a
// 400, so this is a total outage for the model with no other tell — the node
// loads, advertises, reserves, and then every inference fails upstream.
//
// It also names Kronk's own config file, because renaming only the node's key
// leaves the operator with a Kronk whose pool refuses to initialize: a legacy
// bare key in model_config.yaml is rejected on the Kronk side too, and finding
// that out as a second failure after fixing the first is the worse experience.
func kronkRenameHint(candidates []string) string {
	rename := "rename the zs.models key to " + candidates[0]
	if len(candidates) > 1 {
		rename = "several orgs ship this file name (" + strings.Join(candidates, ", ") +
			"); rename the zs.models key to whichever one you installed"
	}
	return "Kronk v1.31.4 canonicalized model ids to provider/modelID and rejects a bare id with a 400, so this model serves nothing — " + rename +
		". Kronk's own ~/.kronk/models/model_config.yaml keys must be canonical too, or its model pool will not initialize."
}

func compareToolUse(rep *doctorReport, id string, c config.ModelContextConfig, m *probe.Model, rt probe.Runtime) {
	if m.ToolsAccepted == nil || c.ToolUse == nil {
		return
	}
	switch {
	case *c.ToolUse && !*m.ToolsAccepted:
		rep.mismatch(mismatch{
			Model: id, Field: "context.tool_use",
			Config: "true", Backend: "rejects tools[]", Status: statusFail,
			Hint: "the node advertises this model as tool-capable, so clients send tools[] and get a 4xx. " + toolHint(rt),
		})
	case !*c.ToolUse && *m.ToolsAccepted:
		rep.mismatch(mismatch{
			Model: id, Field: "context.tool_use",
			Config: "false", Backend: "accepts tools[]", Status: statusWarn,
			Hint: "the backend can tool-call but the node advertises otherwise, so tool-using clients route elsewhere. Set context.tool_use: true.",
		})
	}
	if m.ForcedToolChoice != nil && !*m.ForcedToolChoice && *m.ToolsAccepted {
		backend, hint := "rejected", `normal tool calling works, but a client that FORCES a call — tool_choice:"required" or a named function — gets a 4xx.`
		if m.ForcedToolChoiceAccepted != nil && *m.ForcedToolChoiceAccepted {
			backend = "accepted but ignored"
			hint = `normal tool calling works, and the backend takes tool_choice:"required" without complaint — but does not act on it. A client that depends on forcing a call gets a plain answer and no error, which is harder to notice than a 4xx. ` +
				namedToolChoiceAdvice(m.NamedToolChoice)
		}
		rep.mismatch(mismatch{
			Model: id, Field: `tool_choice:"required"`,
			Config: "(not advertised)", Backend: backend, Status: statusWarn,
			Hint: hint,
		})
	}
}

// namedToolChoiceAdvice says only what the probe established about the obvious
// workaround for an ignored tool_choice:"required" — naming the function.
//
// It used to be recommended unconditionally, which is wrong on a runtime that
// implements the named form as a tools[] FILTER rather than a generation
// constraint: Kronk narrows the offered tools to the named one and leaves the
// model free to answer in prose, so the operator following that advice hits a
// second silent failure. The probe now asks, and this renders the answer.
func namedToolChoiceAdvice(named *bool) string {
	switch {
	case named == nil:
		return "Whether naming the function forces one could not be established, so validate client-side rather than assuming either form works."
	case *named:
		return `A named function (tool_choice:{"type":"function",...}) DOES force a call here — prefer that form.`
	default:
		return "Naming the function does not force one either, so this backend has no working way to force a call: validate client-side and re-ask."
	}
}

func compareReasoning(rep *doctorReport, id string, c config.ModelContextConfig, m *probe.Model) {
	declared := c.Reasoning != nil && c.Reasoning.Supported
	if m.ReasoningEmitted != nil {
		switch {
		case declared && !*m.ReasoningEmitted:
			rep.mismatch(mismatch{
				Model: id, Field: "context.reasoning.supported",
				Config: "true", Backend: "emits no reasoning", Status: statusWarn,
				Hint: "the Responses tool loop replays reasoning items to declared reasoning models. On a model that doesn't actually reason, that replays plain text back into the conversation and can derail it.",
			})
		case !declared && *m.ReasoningEmitted:
			rep.mismatch(mismatch{
				Model: id, Field: "context.reasoning.supported",
				Config: "false", Backend: "emits reasoning", Status: statusWarn,
				Hint: "reasoning replay in the Responses tool loop is gated on this flag, so it is silently OFF for a model that reasons — the classic openai_passthrough + o-series footgun. Set context.reasoning.supported: true.",
			})
		}
	}

	// An effort tier the backend rejects is a hard failure: responsestochat
	// maps a client's reasoning.effort onto the top-level reasoning_effort
	// field, so advertising one turns into a 400 for that client.
	if c.Reasoning == nil || len(c.Reasoning.AllowedEfforts) == 0 || m.ReasoningEffortAccepted == nil {
		return
	}
	declaredList := "[" + strings.Join(c.Reasoning.AllowedEfforts, " ") + "]"

	// The backend refused every tier it was asked about, so the whole declared
	// list is unserviceable however it was arrived at — no need to split it.
	if !*m.ReasoningEffortAccepted {
		rep.mismatch(mismatch{
			Model: id, Field: "context.reasoning.allowed_efforts",
			Config: declaredList, Backend: "rejects reasoning_effort entirely",
			Status: statusFail,
			Hint:   "a client that sets one of these gets a 400 — the node forwards reasoning.effort to the backend as reasoning_effort. Trim the list to what the backend takes, or drop it entirely (an empty list still leaves reasoning.supported: true doing its job).",
		})
		return
	}

	accepted := map[string]bool{}
	if m.Reasoning != nil {
		for _, e := range m.Reasoning.AllowedEfforts {
			accepted[e] = true
		}
	}
	// The ladder is bounded by the model card, so "not accepted" splits in two
	// and only one half is a rejection. A tier the backend ANSWERED with a 4xx
	// is a hard failure. A tier it never answered — outside the card, or the
	// ladder never reached it — leaves "the backend rejects it" an assertion
	// about nothing, the same rule rejectsImageInput and parseTokenCeiling
	// follow for wording they don't recognize: no evidence, no verdict.
	refused := map[string]bool{}
	for _, e := range m.EffortsRefused {
		refused[e] = true
	}
	var rejected, untested []string
	for _, e := range c.Reasoning.AllowedEfforts {
		switch {
		case accepted[e]:
		case refused[e]:
			rejected = append(rejected, e)
		default:
			untested = append(untested, e)
		}
	}

	if len(rejected) > 0 {
		rep.mismatch(mismatch{
			Model: id, Field: "context.reasoning.allowed_efforts",
			Config: declaredList, Backend: "rejects " + strings.Join(rejected, ", "),
			Status: statusFail,
			Hint:   "a client that sets one of these gets a 400 — the node forwards reasoning.effort to the backend as reasoning_effort. Trim the list to what the backend takes, or drop it entirely (an empty list still leaves reasoning.supported: true doing its job).",
		})
	}
	if len(untested) > 0 {
		card := "the model card"
		if m.CatalogID != "" {
			card = "models.dev (" + m.CatalogID + ")"
		}
		rep.mismatch(mismatch{
			Model: id, Field: "context.reasoning.allowed_efforts",
			Config: declaredList, Backend: "does not document " + strings.Join(untested, ", "),
			Status: statusWarn,
			Hint:   "not a rejection — the probe never sent these, because " + card + " doesn't list them, so nothing here says the backend refuses them. The likelier reading is that it accepts and ignores them (xAI does exactly this with reasoning_effort minimal/xhigh on grok-4.5), which costs the user a setting that changes nothing. An older config generated before the probe was bounded to the card is the usual source. Trim them, or keep them if you know this deployment honors them.",
		})
	}
}

// compareModalities is the one comparison here whose evidence has to be the
// ACTIVE probe, so it asks Origins rather than nil-ness. "the backend rejects
// image input" is a statusFail, and m.InputModalities is also written by the
// runner and by models.dev — so a nil check would let a models.dev card stand
// as proof that this deployment refuses images, which it cannot be. That was
// unreachable only while compareConfigToBackend's probe-mode gate returned
// first, which made this guard read as self-sufficient when it wasn't.
//
// max_input_images below needs no such test: nothing but the probe ever writes
// m.MaxInputImages.
func compareModalities(rep *doctorReport, id string, c config.ModelContextConfig, m *probe.Model) {
	declaresImage := containsStr(c.InputModalities, "image")
	backendImage := containsStr(m.InputModalities, "image")
	if declaresImage && !backendImage && m.Origins["input_modalities"] == probe.OriginProbe {
		hint := "clients that send images get a 4xx, and the Responses tool loop will feed produced images back into a model that can't read them."
		if m.ImageRejection != "" {
			// Quote the upstream verbatim. A model the operator knows takes
			// images has to be arguable from the exam's own output, not only
			// by re-running with --trace.
			hint = fmt.Sprintf("the backend answered: %q. %s If that reads like a complaint about the probe's image rather than the model, treat this as a false alarm and report it.",
				m.ImageRejection, hint)
		}
		rep.mismatch(mismatch{
			Model: id, Field: "context.input_modalities",
			Config: "includes image", Backend: "rejects image input", Status: statusFail,
			Hint: hint,
		})
	}
	if c.MaxInputImages > 0 && m.MaxInputImages > 0 && c.MaxInputImages > m.MaxInputImages {
		rep.mismatch(mismatch{
			Model: id, Field: "context.max_input_images",
			Config:  fmt.Sprintf("%d", c.MaxInputImages),
			Backend: fmt.Sprintf("caps at %d", m.MaxInputImages), Status: statusFail,
			Hint: "the node trims to the declared value, so a prompt between the two limits still reaches the backend and 400s.",
		})
	}
}

// compareCapacity checks the effective per-model ticket cap against how many
// requests the backend says it will admit at once. It takes the whole config
// rather than a ModelContextConfig because max_active_tickets is a top-level
// ModelConfig key, and because "declared" and "inherited from the global" are
// different fixes.
//
// Over-declaring is a FAIL, on the same bar context.tool_use and
// context.max_input_images clear: the node advertised capacity it does not have,
// so under load a share of admitted requests fail upstream. Note what that bar
// is NOT — every one of those failures ends in a zero-cost receipt and a full
// refund (zeroCostInputs -> pricing.ChargeFor short-circuits past min_price), so
// no over-declaration in this table costs a payer money. What it costs is a
// request: a round trip, a held slot, and a re-reserve somewhere else, on a
// failure the caller cannot avoid because OTHER callers' concurrency triggers
// it. The neighboring context.context_window is a warn precisely because there
// the affected payer CAN avoid it, by sending a shorter prompt.
//
// The exact right number is in hand either way, so there is nothing to soften.
func compareCapacity(rep *doctorReport, id string, cfg *config.Config, m *probe.Model) {
	if m.MaxConcurrency == 0 {
		return // no signal, no verdict
	}
	declared := cfg.Zs.MaxActiveTicketsFor(id)
	rail := railOwnCap(cfg, func(z *config.HayaiConfig) int { return z.MaxActiveTicketsFor(id) })
	declared += rail
	backend := int(m.MaxConcurrency)
	if declared == backend {
		return
	}

	configSide := fmt.Sprintf("%d", declared)
	if rail > 0 {
		// The Solana rail's own pool runs beside this one, so the backend sees
		// the sum, and the fix is the sum: lowering one knob to the backend's
		// figure leaves the other on top of it. Fail over, warn under, as below.
		status := statusWarn
		if declared > backend {
			status = statusFail
		}
		rep.mismatch(mismatch{
			Model: id, Field: "max_active_tickets",
			Config:  fmt.Sprintf("%d (%d + %d from rails.solana.zs.max_active_tickets)", declared, declared-rail, rail),
			Backend: fmt.Sprintf("admits %d", backend),
			Status:  status,
			Hint:    fmt.Sprintf("the two rails' pools together admit %d concurrent requests for this model and the backend runs %d. Size zs.max_active_tickets (or zs.models[%q].max_active_tickets) and rails.solana.zs.max_active_tickets so they sum to %d.", declared, backend, id, backend),
		})
		return
	}
	// Name the key that actually holds the number. On an inherited value the
	// global is the honest fix — it is also what every model the operator did
	// NOT list runs on — and pointing at the per-model key instead would walk a
	// uniform pool into N overrides with the global still wrong underneath them,
	// the exact shape resolveCapacity's collapse exists to avoid. The per-model
	// key stays in the hint as the escape hatch for a pool that disagrees.
	fix := fmt.Sprintf("Set zs.models[%q].max_active_tickets: %d", id, backend)
	if mc, ok := cfg.Zs.Models[id]; !ok || mc.MaxActiveTickets == 0 {
		configSide += " (inherited from zs.max_active_tickets)"
		fix = fmt.Sprintf("Set zs.max_active_tickets: %d, or zs.models[%q].max_active_tickets: %d if the rest of the pool is sized differently", backend, id, backend)
	}
	backendSide := fmt.Sprintf("admits %d", backend)

	if declared > backend {
		rep.mismatch(mismatch{
			Model: id, Field: "max_active_tickets",
			Config: configSide, Backend: backendSide, Status: statusFail,
			Hint: fmt.Sprintf("the node admits more concurrent requests than the backend will run, so under load the excess stalls or is rejected upstream with the payer's escrow already open. They are refunded in full (the receipt settles at zero), but they lose the round trip and re-reserve elsewhere — on a failure other callers' concurrency caused, which they had no way to avoid. %s.", fix),
		})
		return
	}
	rep.mismatch(mismatch{
		Model: id, Field: "max_active_tickets",
		Config: configSide, Backend: backendSide, Status: statusWarn,
		Hint: fmt.Sprintf("the backend would take %d concurrent requests for this model; the node turns the rest away with 429 no_capacity before they reach it, so paid work routes to another operator while the hardware idles. %s, and confirm the cap was actually binding on zs_reserve_capacity_denied_total{model=%q}.", backend, fix, id),
	})
}

// compareGlobalCapacity is the whole-backend counterpart, for a runtime that
// reports one server-wide slot count instead of a per-model figure — llama.cpp's
// /props.total_slots, the same number the wizard sizes zs.max_active_tickets
// from. Kronk never lands here; its capacity is per model.
//
// Warn in BOTH directions, unlike compareCapacity, because llama-server queues
// past --parallel rather than refusing. Over-declaring therefore costs latency
// on work that is already admitted and already priced, not a paid-for refusal,
// and neither direction is the client-visible rejection that earns a fail.
func compareGlobalCapacity(rep *doctorReport, cfg *config.Config, r *probe.Report) {
	slots := r.SuggestedMaxActiveTickets
	rail := railOwnCap(cfg, func(z *config.HayaiConfig) int { return z.MaxActiveTickets })
	declared := cfg.Zs.MaxActiveTickets + rail
	if slots == 0 || declared == slots {
		return
	}
	hint := "the node admits more concurrent tickets than the backend has slots, so the excess queues upstream. Nothing is refused — it just adds wait to requests the payer is already being charged for."
	if declared < slots {
		hint = "the node caps reserves below what the backend can run, so paid work routes to another operator while slots sit idle. Confirm the cap was actually binding on zs_reserve_capacity_denied_total before raising it."
	}
	configSide := fmt.Sprintf("%d", declared)
	if rail > 0 {
		configSide = fmt.Sprintf("%d (%d + %d from rails.solana.zs.max_active_tickets)", declared, cfg.Zs.MaxActiveTickets, rail)
		hint += fmt.Sprintf(" The two rails' pools run side by side, so size the two caps to sum to %d.", slots)
	}
	rep.mismatch(mismatch{
		Field:  "zs.max_active_tickets",
		Config: configSide,
		// Name the runtime: the number's credibility depends on where it came from.
		Backend: fmt.Sprintf("%s reports %d slots", r.Runtime, slots),
		Status:  statusWarn,
		Hint:    hint,
	})
}

// railOwnCap is what a Solana rail with its own ticket cap adds to the
// backend's load on top of the node's cap (read from the rail's config by
// capOf), and 0 when the node serves one rail or both share one pool.
func railOwnCap(cfg *config.Config, capOf func(*config.HayaiConfig) int) int {
	sol := cfg.SolanaRail()
	if sol == nil || sol.SharesSlotPool() {
		return 0
	}
	return capOf(&sol.Zs)
}

func compareWindows(rep *doctorReport, id string, c config.ModelContextConfig, m *probe.Model) {
	if c.ContextWindow > 0 && m.ContextWindow > 0 && c.ContextWindow > m.ContextWindow {
		rep.mismatch(mismatch{
			Model: id, Field: "context.context_window",
			Config:  fmt.Sprintf("%d", c.ContextWindow),
			Backend: fmt.Sprintf("%d (from %s)", m.ContextWindow, m.Origins["context_window"]), Status: statusWarn,
			Hint: "the node sizes reserves against the declared window, so a request the payer paid for can still exceed what the backend accepts.",
		})
	}

	// A cap at or above the window is unroutable, not merely over-declared: the
	// reservation is input + max_output, so the fit check becomes
	// input + window <= window (false for every non-empty prompt) and this node's
	// own reserve gate refuses it as well. It loads and advertises the model, and
	// serves nobody — a hard failure, unlike the warnings around it.
	//
	// The window is whichever one the node will actually advertise: config wins,
	// but a model may legitimately declare a cap and NO window (opting out of
	// input-ceiling enforcement while still pinning the output cap), and
	// advertisedModels then publishes the DISCOVERED window alongside the
	// declared cap. Checking only the configured window would miss that pairing
	// entirely — and this command has the probed number in hand, one line above.
	if window := effectiveWindow(c, m); c.MaxOutputTokens > 0 && window > 0 && c.MaxOutputTokens >= window {
		source := "declared"
		if c.ContextWindow == 0 {
			source = fmt.Sprintf("discovered, from %s", m.Origins["context_window"])
		}
		rep.mismatch(mismatch{
			Model: id, Field: "context.max_output_tokens",
			Config:  fmt.Sprintf("%d", c.MaxOutputTokens),
			Backend: fmt.Sprintf("context_window is %d (%s)", window, source), Status: statusFail,
			Hint: "a reservation covers input+output, so a cap at or above the window leaves no room for a prompt — every candidate check fails and this node is never selected for the model. A quarter of the window is a good starting point.",
		})
		return
	}

	// A MISSING cap is reported by the caller, collapsed across models — see
	// reportMissingOutputCaps. It is the common case, so a per-model row would
	// repeat the same long explanation once per entry in the catalog.
	if c.MaxOutputTokens == 0 {
		return
	}

	if m.MaxOutputTokens > 0 && c.MaxOutputTokens > m.MaxOutputTokens {
		rep.mismatch(mismatch{
			Model: id, Field: "context.max_output_tokens",
			Config:  fmt.Sprintf("%d", c.MaxOutputTokens),
			Backend: fmt.Sprintf("%d (from %s)", m.MaxOutputTokens, m.Origins["max_output_tokens"]), Status: statusWarn,
			Hint: "the node advertises a ceiling the backend will not honor, so a caller that asks for the advertised maximum is rejected upstream after paying.",
		})
	}
}

// effectiveWindow is the context window this node will actually advertise for
// the model: the configured one when set, else whatever discovery found.
// Mirrors the overlay in Server.advertisedModels, which applies the configured
// value only when it is non-zero.
func effectiveWindow(c config.ModelContextConfig, m *probe.Model) uint64 {
	if c.ContextWindow > 0 {
		return c.ContextWindow
	}
	if m == nil {
		return 0
	}
	return m.ContextWindow
}

// reportMissingOutputCaps emits ONE row for every model with no declared
// output ceiling, rather than one per model.
//
// Collapsed on purpose: an absent ceiling is the common state, so a per-model
// row repeats the same ~450-character explanation once per catalog entry and
// buries the findings that are specific. The per-model suggestion still appears
// — it is the actionable part — but the reasoning is stated once.
func reportMissingOutputCaps(rep *doctorReport, missing []string, suggestions map[string]uint64) {
	if len(missing) == 0 {
		return
	}
	sort.Strings(missing)
	parts := make([]string, 0, len(missing))
	for _, id := range missing {
		if s := suggestions[id]; s > 0 {
			parts = append(parts, fmt.Sprintf("%s → %d", id, s))
			continue
		}
		parts = append(parts, id)
	}
	rep.mismatch(mismatch{
		Field:  "context.max_output_tokens",
		Config: fmt.Sprintf("(not set) on %d model(s)", len(missing)),
		// The arrow values are the suggestion, not something the backend said.
		Backend: strings.Join(parts, ", "),
		Status:  statusWarn,
		Hint: fmt.Sprintf("callers that don't name a number reserve clamp(context_window/4, 256, %d), so long answers are capped there; and a caller that DOES ask for more meets no cap here, reaches the backend, and 400s after the payer's escrow is already open. The value after each arrow is a suggested starting point — set it under context.max_output_tokens, or re-run `zs-node init --from`, which now asks.",
			selection.DefaultMaxOutputCeiling),
	})
}

// missingOutputCapSuggestion is the value to propose for a model with no
// declared ceiling: whatever discovery learned, else the proportionate slice of
// whichever window the node will advertise. Zero when neither is known.
func missingOutputCapSuggestion(c config.ModelContextConfig, m *probe.Model) uint64 {
	// A probed ceiling is the model's real one, so prefer it. Otherwise
	// propose the number an omitting caller would derive anyway, which at least
	// makes the operator's declaration match what clients already assume.
	if m != nil && m.MaxOutputTokens > 0 {
		return m.MaxOutputTokens
	}
	if window := effectiveWindow(c, m); window > 0 {
		return selection.DeriveMaxOutput(window, 0, selection.DefaultMaxOutputCeiling)
	}
	return 0
}

// sortMismatches groups by model so the rendered table reads as one block per
// model, with the backend-wide rows (empty model) first.
func sortMismatches(rep *doctorReport) {
	sort.SliceStable(rep.Mismatches, func(i, j int) bool {
		return rep.Mismatches[i].Model < rep.Mismatches[j].Model
	})
}

func containsStr(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
