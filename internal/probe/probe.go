/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package probe interrogates an LLM backend and reports what it is, what it
// serves, and what it can actually do — the discovery half of `zs-node init`.
//
// It answers three questions the operator would otherwise answer by hand:
//
//  1. What runtime is this, and what is its real API root? (fingerprint.go)
//  2. Which endpoints does it implement — is /v1/responses native, does
//     streaming report usage? (endpoints.go)
//  3. Per model: context window, modalities, tool use, reasoning, image caps,
//     cached-token reporting, and price. (capability.go, catalog.go)
//
// The layering rule is that a live probe of THIS deployment outranks any
// catalog claim about the model in the abstract: a vLLM started without
// --enable-auto-tool-choice cannot tool-call regardless of what the model card
// says. Origins on each resolved field record which layer won, so the wizard
// can explain every value it writes.
//
// Nothing here reads operator or user content. Probe requests carry a fixed
// synthetic prompt, and only upstream *error* text is ever quoted back.
package probe

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TxnLab/zs-node/internal/llm"
)

// Interrogate runs the full discovery pass against a target and returns the
// report. An unreachable backend is not an error return — it is a report with
// an error-severity finding, because the wizard wants to show the operator
// what it tried. A non-nil error means the request itself was malformed.
func Interrogate(ctx context.Context, t Target, o Options, log *slog.Logger) (*Report, error) {
	if strings.TrimSpace(t.BaseURL) == "" {
		return nil, fmt.Errorf("probe: base URL is required")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if o.Mode == "" {
		o.Mode = ModeFull
	}
	// Strip any credentials embedded in the base URL up front, so no downstream
	// use — request URLs, evidence, error strings, rep.Target/ResolvedBase, or
	// the generated config — ever carries them. Auth rides the API key header.
	cleanBase, hadUserinfo := stripURLUserinfo(t.BaseURL)
	t.BaseURL = cleanBase
	t = t.WithTracer(o.Tracer)

	rep := &Report{
		Target:      strings.TrimRight(t.BaseURL, "/"),
		Runtime:     RuntimeUnknown,
		ProbeMode:   o.Mode,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if hadUserinfo {
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Summary:  "credentials in the backend URL were ignored",
			Detail:   "the base URL included userinfo (user:pass@host); it was not used to probe and is not written to the config or the report",
			Hint:     "put upstream credentials in the API key env var (e.g. NODE_LLM_OPENAI_API_KEY), not the URL.",
		})
	}

	// The catalog fetch is independent of everything the backend says, so it
	// overlaps the network round-trips below.
	catCh := make(chan *Catalog, 1)
	go func() {
		if o.Offline {
			catCh <- nil
			return
		}
		cat, err := LoadCatalog(ctx, o.CatalogURL, o.CacheDir, t.HTTP)
		if err != nil {
			log.Debug("model catalog unavailable; continuing without pricing enrichment", slog.Any("err", err))
		}
		catCh <- cat
	}()

	base, modelsBody, ok := resolveBase(ctx, t, rep)
	rep.ResolvedBase = base
	if !ok {
		rep.Provider = RuntimeUnknown.Provider()
		<-catCh
		return rep, nil
	}
	t.BaseURL = base

	fp := identify(ctx, t, base, modelsBody, rep)
	rep.Runtime = fp.Runtime
	rep.Version = fp.Version
	rep.Provider = fp.Runtime.Provider()
	rep.SuggestedMaxActiveTickets = fp.TotalSlots

	if fp.Runtime == RuntimeVertexAI {
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Summary:  "Vertex AI endpoint detected",
			Detail:   "Vertex authenticates with Application Default Credentials, not a bearer token, and the node has a dedicated llm.provider: vertexai for it",
			Hint:     "the generated config uses provider: vertexai with an operator-declared model list — Vertex publishes no /v1/models the node can read, so declare each model and its context window by hand.",
		})
		<-catCh
		return rep, nil
	}

	// Passive metadata: whatever the runtime publishes about its own models.
	rep.Models = discoverModels(ctx, t, fp, rep, o.Tracer, log)
	// Sorted at construction, not as a final presentation step. discoverModels
	// builds the slice by ranging a map, and abTarget resolves "the first model
	// that accepted tools" straight off it — so the Responses A/B ran against a
	// different model on every run against an unchanged backend, and the two can
	// legitimately disagree. activeProbeTargets is the only other order-sensitive
	// reader and it sorts its own filtered copy (which is in turn what keeps
	// endpointRepresentative stable), so this is not that guard moved up: it makes
	// the ordering a property of the slice, holding for readers added later too.
	rep.sortModels()
	if len(rep.Models) == 0 {
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Summary:  "backend advertises no models",
			Detail:   fmt.Sprintf("%s/models returned an empty list", base),
			Hint:     "load a model in the backend and re-run, or declare the models you serve by hand — a node with an empty catalog advertises nothing and is never selected.",
		})
	}

	// Catalog enrichment, weakest layer above HuggingFace.
	if cat := <-catCh; cat != nil {
		log.Debug("model catalog loaded", slog.Int("entries", cat.Len()))
		// Pin the catalog to the provider this backend actually bills against
		// before any lookup. A popular model is listed by its first-party
		// vendor AND by a dozen resellers, at different prices — without this
		// the wizard would price the node off whichever card it happened to
		// pick. fp.Version carries the vendor display name for a recognized
		// gateway host (see knownGateways).
		if id := cat.PreferProvider(base, fp.Version); id != "" {
			log.Debug("catalog provider pinned", slog.String("provider", id))
			rep.addEvidence(Evidence{
				Signal: "catalog_provider",
				URL:    base,
				Detail: fmt.Sprintf("pricing and limits read from the %q provider's models.dev entry", id),
			})
		} else {
			log.Debug("no catalog provider matched the backend; using the richest entry per model")
		}
		for i := range rep.Models {
			applyCatalog(&rep.Models[i], cat.Lookup(rep.Models[i].ID))
		}
	}

	// Classify non-chat models from the /v1/models modality metadata: image
	// generation models (routed to the image_llm backend) and models whose
	// output the node can't serve (video/audio — excluded quietly). Runs before
	// active probing so neither is chat/vision-probed, and before ResolveIdentity
	// so neither draws a provenance error.
	for id, c := range classifyModelsFromBody(modelsBody) {
		m := rep.Model(id)
		if m == nil {
			continue
		}
		switch {
		case c.incompatible:
			m.Incompatible = true
			m.IncompatibleReason = c.incompatibleReason
		case c.isImage:
			m.ImageModel = true
			m.ImageUpstreamCostUSD = c.imageCostUSD
		case c.unsupported:
			m.Unsupported = true
			m.UnsupportedReason = c.outputKind
		}
	}

	if o.Mode == ModeFull {
		runActiveProbes(ctx, t, base, o, rep)
	}

	return rep, nil
}

// runActiveProbes drives the endpoint matrix and the per-model capability
// suite. The endpoint matrix runs against one representative model; the
// capability suite runs per model, bounded by MaxActiveModels.
func runActiveProbes(ctx context.Context, t Target, base string, o Options, rep *Report) {
	targets := activeProbeTargets(rep, o)
	if len(targets) == 0 {
		return
	}

	// The endpoint matrix runs one representative chat request, so it must not
	// be an embedding model (which would fail every chat probe and abort the
	// whole matrix). Prefer a non-embedding target.
	rep0 := endpointRepresentative(targets, rep)
	rep.Endpoints.Model = rep0
	probeEndpoints(ctx, t, base, rep0, rep)
	if !rep.Endpoints.ChatCompletions.OK {
		// Nothing downstream can succeed if the base chat call doesn't; the
		// finding is already recorded.
		return
	}
	probeEmbeddings(ctx, t, base, rep0, rep)
	// Each model is asked unless the representative already showed the route
	// missing outright (then translation is on regardless). A representative
	// whose token-carrying probe was inconclusive is asked again, the
	// zero-token way, because the node's boot check reads that answer as
	// "present" and goes on to the next model.
	if !o.SkipResponsesRoutes && rep.Endpoints.Responses.Probed && !slices.Contains(rep.Endpoints.ResponsesMissing, rep0) {
		var ask []string
		for _, id := range targets {
			if id != rep0 || !rep.Endpoints.Responses.OK {
				ask = append(ask, id)
			}
		}
		probeResponsesRoutes(ctx, t, base, ask, rep)
	}

	// Per-model probes run concurrently across models but sequentially within
	// a model (the sub-probes share a Model and its origin map). Bounded by
	// MaxActiveModels, which is small.
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, id := range targets {
		m := rep.Model(id)
		if m == nil {
			continue
		}
		wg.Add(1)
		go func(m *Model) {
			defer wg.Done()
			// Each goroutine accumulates into its own sub-report, then merges
			// under the lock — Report.ActiveCalls and Findings are shared.
			// Runtime is copied in so runtime-aware findings (e.g. the
			// tool-rejection hint) resolve correctly off the sub-report.
			sub := &Report{Runtime: rep.Runtime}
			probeModel(ctx, t, base, m, sub)
			mu.Lock()
			rep.ActiveCalls += sub.ActiveCalls
			for _, f := range sub.Findings {
				rep.addFinding(f)
			}
			mu.Unlock()
		}(m)
	}
	wg.Wait()

	reconcileChatProbeFailures(rep, targets)

	// The Responses A/B runs last: it picks its model from what the per-model
	// probes just established about tool support, so it can't run earlier.
	if !o.CompareResponsesPaths {
		return
	}
	model, forced := abTarget(rep, o.ABModel)
	if model == "" {
		rep.addFinding(abSkipFinding(rep, o.ABModel))
		return
	}
	rep.ResponsesPaths = CompareResponsesPaths(ctx, t, base, model, forced)
	rep.ActiveCalls += rep.ResponsesPaths.Calls
}

// reconcileChatProbeFailures turns the recorded per-model chat-probe failures
// into the right number of conclusions — which is sometimes one, about the
// backend, rather than one per model.
//
// A 5xx on a plain completion used to mean "this looks like an embedding or
// non-chat model" on the spot. That verdict is expensive: an Embedding model is
// dropped from the catalog, skipped by every capability check, and excluded from
// a generated config by `zs-node init`. Two observations make it unsafe from one
// request:
//
//   - When EVERY probed model fails that way, the backend stopped answering.
//     Reporting N models as embeddings hides one event behind N wrong verdicts,
//     and a wedged runtime is exactly how it happens (an OOM mid-run leaves the
//     metadata endpoints answering while inference 500s).
//   - When the endpoint matrix already got a plain completion out of THIS model
//     seconds earlier, the run holds direct evidence against its own conclusion.
//
// Neither case leaves the model looking healthy: both file a finding. They just
// stop short of a claim the evidence doesn't carry.
//
// A model that got NO answer (ChatProbeNoAnswer) is a failure here too, and
// counting it as one is what keeps the all-failed guard honest: a wedged runtime
// rarely fails uniformly — some models 500, the rest time out — and while only
// the 5xx half counted, a mixed wedge read as "1 of 4 failed", took the
// per-model branch, and called that one model an embedding. It never becomes an
// Embedding verdict itself, because a connection that died carries no evidence
// about the model behind it.
func reconcileChatProbeFailures(rep *Report, targets []string) {
	var failed, unanswered []*Model
	eligible := 0
	for _, id := range targets {
		m := rep.Model(id)
		// Skip what was excluded before any chat probe ran, so those don't pad
		// the denominator and mask an all-failed run.
		if m == nil || m.Embedding || m.UnservableAsChat() {
			continue
		}
		eligible++
		switch {
		case m.ChatProbeNoAnswer != "":
			unanswered = append(unanswered, m)
		case m.ChatProbeFailed != "":
			failed = append(failed, m)
		}
	}
	if len(failed)+len(unanswered) == 0 {
		return
	}
	if len(failed)+len(unanswered) == eligible {
		rep.addFinding(Finding{
			Severity: SeverityError,
			Summary:  "the backend stopped answering chat requests mid-probe",
			Detail: fmt.Sprintf("every probed model failed a plain completion (%s) — including models this run had already reached",
				allFailedReason(failed, unanswered)),
			Hint: "no per-model capability was recorded, and none of these is being called an embedding model: one backend failing is the simpler reading of every model failing at once. Check the backend's own logs, and re-run once it is serving.",
		})
		return
	}
	for _, m := range unanswered {
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Model:    m.ID,
			Summary:  "chat probe got no answer",
			Detail: fmt.Sprintf("a plain completion never came back (%s), so nothing was recorded for this model",
				m.ChatProbeNoAnswer),
			Hint: "NOT treated as an embedding model — a dropped connection is evidence about the backend, not about the model. Its capabilities are UNKNOWN rather than absent; re-run, or inspect the model.basic step with --trace.",
		})
	}
	for _, m := range failed {
		if rep.Endpoints.Model == m.ID && rep.Endpoints.ChatCompletions.OK {
			rep.addFinding(Finding{
				Severity: SeverityWarn,
				Model:    m.ID,
				Summary:  "chat probe failed after this same model had already answered",
				Detail: fmt.Sprintf("the endpoint matrix completed a plain chat request against this model, then its capability probe failed (%s)",
					m.ChatProbeFailed),
				Hint: "NOT treated as an embedding model — this run proved it serves chat. Its capability rows are missing rather than wrong; re-run to fill them in.",
			})
			continue
		}
		m.Embedding = true
		rep.addFinding(Finding{
			Severity: SeverityInfo,
			Model:    m.ID,
			Summary:  "does not serve chat completions",
			Detail:   fmt.Sprintf("a plain completion failed (%s) — this looks like an embedding or non-chat model", m.ChatProbeFailed),
			Hint:     "excluded from the catalog: the node serves chat and image models, not embeddings.",
		})
	}
}

// allFailedReason picks the one failure the backend-wide finding quotes. A 5xx
// is preferred over a dropped connection because it is the more specific of the
// two — a status and often an error page the operator can search their logs for,
// where a transport error only says the socket went away.
func allFailedReason(failed, unanswered []*Model) string {
	if len(failed) > 0 {
		return failed[0].ChatProbeFailed
	}
	return unanswered[0].ChatProbeNoAnswer
}

// endpointRepresentative picks the model the endpoint matrix probes with: the
// first target that is neither an embedding nor an image-generation model, so
// the base chat probe doesn't fail on a model that serves no chat surface
// (which would abort the whole active suite). The image guard matters for the
// --models path, where image ids aren't pre-excluded the way the auto-discovery
// path excludes them. Falls back to the first target when every one is
// non-chat.
func endpointRepresentative(targets []string, rep *Report) string {
	for _, id := range targets {
		if m := rep.Model(id); m != nil && !m.Embedding && !m.UnservableAsChat() {
			return id
		}
	}
	return targets[0]
}

// activeProbeTargets picks which models get the active suite: the operator's
// explicit --models list when given, else the first MaxActiveModels
// discovered ids. A gateway advertising hundreds of models would otherwise
// fire thousands of billable requests.
func activeProbeTargets(rep *Report, o Options) []string {
	limit := o.MaxActiveModels
	if limit <= 0 {
		limit = defaultMaxActiveModels
	}
	if len(o.Models) > 0 {
		var out []string
		// Dedup: two identical --models ids resolve to the SAME *Model pointer
		// (Report.Model returns &r.Models[i]), and probing it from two
		// goroutines races its origin map — a fatal "concurrent map writes".
		seen := make(map[string]bool, len(o.Models))
		for _, want := range o.Models {
			if seen[want] {
				continue
			}
			seen[want] = true
			if rep.Model(want) != nil {
				out = append(out, want)
			} else {
				rep.addFinding(Finding{
					Severity: SeverityWarn,
					Model:    want,
					Summary:  "requested model is not advertised by the backend",
					Hint:     "check the id against the backend's /v1/models list.",
				})
			}
		}
		return out
	}
	var all []string
	for _, m := range rep.Models {
		// Image-generation models are served via the image backend, not chat, and
		// unsupported-output models (video/audio) have no route at all — a
		// chat/vision probe against either only fails, and if one were picked as
		// the endpoint representative it would abort the whole matrix.
		if m.UnservableAsChat() {
			continue
		}
		all = append(all, m.ID)
	}
	sort.Strings(all)
	if len(all) <= limit {
		return all
	}
	// A catalog far larger than the cap, on a NAMED commercial gateway, is an
	// aggregator's whole inventory rather than a deployment. The cap would then
	// spend real money probing the alphabetically-first few — `agentica-org/…`,
	// `ai21/…` — which are overwhelmingly unlikely to be the models the operator
	// serves, and the ones they DO pick fall back to catalog metadata either
	// way. So probe none and say why: same outcome for the selected models,
	// minus the bill.
	//
	// The gate is Runtime+Version, not !SelfHosted(): RuntimeGateway is also the
	// fallback verdict for any reachable-but-unidentified OpenAI-shaped backend,
	// including a local one under test, and only a knownGateways match sets
	// Version. An explicit --models list is handled above and never reaches here.
	if rep.Runtime == RuntimeGateway && rep.Version != "" && len(all) > catalogNotDeploymentFactor*limit {
		rep.addFinding(Finding{
			Severity: SeverityInfo,
			Summary:  fmt.Sprintf("skipped per-model capability probing (%d models advertised)", len(all)),
			Detail: "probing a handful of alphabetically-first ids off a catalog this size costs money " +
				"and almost certainly misses the ones you serve; every model keeps its catalog metadata",
			Hint: "re-run with --models=a,b,c to capability-probe exactly the models you intend to serve.",
		})
		return nil
	}
	rep.addFinding(Finding{
		Severity: SeverityInfo,
		Summary:  fmt.Sprintf("active probing limited to %d of %d models", limit, len(all)),
		Detail:   "the remaining models keep whatever the runtime and the model catalog reported",
		Hint:     "pass --models=a,b,c to probe a specific set.",
	})
	return all[:limit]
}

// discoverModels reads the runtime's own model metadata, reusing the very
// same provider implementations the daemon uses — llm.LlamaCppProvider reads
// /props, llm.LMStudioProvider reads /api/v1/models, and the passthrough
// parses max_model_len plus the Moonshot extended card. One discovery code
// path, so the wizard can't disagree with the node it is configuring.
func discoverModels(ctx context.Context, t Target, fp fingerprint, rep *Report, tr *Tracer, log *slog.Logger) []Model {
	discovered, err := runtimeDiscovery(ctx, t, fp, tr, log)
	if err != nil {
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Summary:  "runtime model discovery failed",
			Detail:   err.Error(),
			Hint:     "the model list from /v1/models is still used; per-model metadata may be missing.",
		})
	}

	out := make([]Model, 0, len(discovered))
	for id, d := range discovered {
		m := Model{ID: id, Embedding: isEmbeddingID(id)}
		if d.ContextWindow > 0 && m.claim("context_window", OriginRunner) {
			m.ContextWindow = d.ContextWindow
		}
		if d.MaxOutputTokens > 0 && m.claim("max_output_tokens", OriginRunner) {
			m.MaxOutputTokens = d.MaxOutputTokens
		}
		if len(d.InputModalities) > 0 && m.claim("input_modalities", OriginRunner) {
			m.InputModalities = d.InputModalities
		}
		if len(d.OutputModalities) > 0 && m.claim("output_modalities", OriginRunner) {
			m.OutputModalities = d.OutputModalities
		}
		if d.ToolUse != nil && m.claim("tool_use", OriginRunner) {
			m.ToolUse = d.ToolUse
		}
		if d.Reasoning != nil && m.claim("reasoning", OriginRunner) {
			m.Reasoning = &Reasoning{
				Supported:      d.Reasoning.Supported,
				AllowedEfforts: d.Reasoning.AllowedEfforts,
				DefaultEffort:  d.Reasoning.DefaultEffort,
			}
		}
		// Kronk's per-model admission capacity. Nothing else bids for this
		// field, so the claim is trivially satisfied — it goes through claim()
		// anyway so the wizard can attribute it like every sibling.
		if d.MaxConcurrency > 0 && m.claim("max_concurrency", OriginRunner) {
			m.MaxConcurrency = d.MaxConcurrency
		}
		if d.Quantization != "" {
			m.Quantization = d.Quantization
			m.setOrigin("quantization", OriginRunner)
		}
		if d.Parameters > 0 {
			m.Parameters = d.Parameters
			m.setOrigin("parameters", OriginRunner)
		}
		// A runner that knows which public artifact its weights came from
		// (Kronk, from its models-directory layout) hands us the provenance
		// ref outright. ResolveIdentity prefers it over the name-based Hub
		// search, so record it before that runs.
		if d.Source != "" && m.claim("source", OriginRunner) {
			m.Source = d.Source
		}
		applyOllama(&m, fp)
		out = append(out, m)
	}
	return out
}

// isEmbeddingID reports whether a model id names an embedding model rather
// than a chat/vision one, by the naming conventions embedding models follow.
// It's a first-pass filter: the per-model basic-chat probe confirms it (an
// embedding model fails a plain completion with a server error), and passive
// mode relies on it alone. False positives are unlikely — a chat model rarely
// carries these markers — and the operator sees the exclusion note either way.
func isEmbeddingID(id string) bool {
	l := strings.ToLower(id)
	if strings.Contains(l, "embed") || strings.Contains(l, "reranker") || strings.Contains(l, "rerank") {
		return true
	}
	// Common embedding families whose names don't contain "embed".
	for _, marker := range []string{"bge-", "gte-", "e5-", "/e5", "nomic-", "jina-embeddings", "instructor-"} {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

// applyOllama folds Ollama's native /api/show detail into a model. Ollama is
// the one self-hosted runtime that publishes a capability list, so it fills
// tool use and vision without any active probing.
func applyOllama(m *Model, fp fingerprint) {
	if fp.Runtime != RuntimeOllama || fp.Ollama == nil {
		return
	}
	o, ok := fp.Ollama[m.ID]
	if !ok {
		return
	}
	if len(o.Capabilities) > 0 {
		if m.claim("tool_use", OriginRunner) {
			m.ToolUse = boolPtr(o.has("tools"))
		}
		if m.claim("input_modalities", OriginRunner) {
			if o.has("vision") {
				m.InputModalities = []string{"text", "image"}
			} else {
				m.InputModalities = []string{"text"}
			}
		}
		if m.claim("reasoning", OriginRunner) {
			m.Reasoning = &Reasoning{Supported: o.has("thinking")}
		}
	}
	if o.ContextLength > 0 && m.claim("context_window", OriginRunner) {
		m.ContextWindow = o.ContextLength
	}
	if o.Quantization != "" {
		m.Quantization = o.Quantization
		m.setOrigin("quantization", OriginRunner)
	}
	if o.Family != "" && m.claim("family", OriginRunner) {
		m.Family = o.Family
	}
}

// runtimeDiscovery builds the provider matching the fingerprinted runtime and
// asks it for its discovered-model map — the daemon's own code path.
func runtimeDiscovery(ctx context.Context, t Target, fp fingerprint, tr *Tracer, log *slog.Logger) (map[string]llm.DiscoveredModel, error) {
	base := llm.NewOpenAIPassthrough(t.BaseURL, t.APIKey, probeTimeout, log)
	if t.HTTP != nil {
		base.Client = t.HTTP
	}
	// These requests are the one part of the interrogation that doesn't pass
	// through Target.do — the provider owns the HTTP. Wrap the transport so
	// they still reach the trace.
	if tr != nil {
		client := *httpClientOrDefault(base.Client)
		client.Transport = tr.roundTripper(client.Transport, "discovery")
		base.Client = &client
	}
	var p llm.Provider = base
	switch fp.Runtime {
	case RuntimeLlamaCpp:
		p = llm.NewLlamaCppProvider(base, log)
	case RuntimeLMStudio:
		p = llm.NewLMStudioProvider(base, log)
	case RuntimeKronk:
		p = llm.NewKronkProvider(base, log)
	}
	return p.DiscoveredModels(ctx)
}

// httpClientOrDefault is a small helper for callers that want the same
// bounded client the probe uses.
func httpClientOrDefault(hc *http.Client) *http.Client {
	if hc != nil {
		return hc
	}
	return &http.Client{Timeout: probeTimeout}
}
