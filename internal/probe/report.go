/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Runtime is the fingerprinted backend kind. It is richer than
// config.LLMConfig.Provider on purpose: "vllm" and "sglang" both map to
// llm.provider=openai_passthrough, but knowing which one it is lets the
// wizard give runtime-specific advice ("pass --enable-auto-tool-choice").
type Runtime string

const (
	RuntimeUnknown  Runtime = "unknown"
	RuntimeVLLM     Runtime = "vllm"
	RuntimeSGLang   Runtime = "sglang"
	RuntimeLlamaCpp Runtime = "llamacpp"
	RuntimeLMStudio Runtime = "lmstudio"
	RuntimeKronk    Runtime = "kronk"
	RuntimeOllama   Runtime = "ollama"
	RuntimeTGI      Runtime = "tgi"
	RuntimeOpenAI   Runtime = "openai"
	RuntimeVertexAI Runtime = "vertexai"
	// RuntimeGateway is a hosted OpenAI-compatible endpoint that isn't one of
	// the self-hosted runtimes above — z.ai, xAI, Moonshot, OpenRouter, and
	// friends. They behave like openai_passthrough and price like a vendor.
	RuntimeGateway Runtime = "gateway"
)

// Provider maps a fingerprinted runtime onto the llm.provider config value.
// The lmstudio / llamacpp / kronk providers exist because those runtimes
// publish native metadata endpoints the node reads; everything else that
// speaks OpenAI HTTP is openai_passthrough. Getting kronk wrong is worse than
// losing metadata: its ids never name the repo it serves, so without the
// dedicated provider's source reporting the identity gate either drops every
// model (bare GGUF file stems, Kronk <= v1.31.3) or admits them all on a guessed
// ref for a repo that does not exist (canonical "<org>/<file stem>", v1.31.4+).
func (r Runtime) Provider() string {
	switch r {
	case RuntimeLlamaCpp:
		return "llamacpp"
	case RuntimeLMStudio:
		return "lmstudio"
	case RuntimeKronk:
		return "kronk"
	case RuntimeVertexAI:
		return "vertexai"
	default:
		return "openai_passthrough"
	}
}

// SelfHosted reports whether the operator runs the inference themselves. It
// drives the pricing question: a self-hosted runtime has no per-token upstream
// bill to mark up, so the catalog's rates are a market reference rather than a
// cost floor.
func (r Runtime) SelfHosted() bool {
	switch r {
	case RuntimeVLLM, RuntimeSGLang, RuntimeLlamaCpp, RuntimeLMStudio, RuntimeKronk, RuntimeOllama, RuntimeTGI:
		return true
	default:
		return false
	}
}

// Origin records where a resolved value came from. Ordered weakest to
// strongest; the merge in resolveModels keeps the strongest wins.
type Origin string

const (
	OriginNone    Origin = ""
	OriginHF      Origin = "huggingface"
	OriginCatalog Origin = "models.dev"
	// OriginGateway is the upstream gateway's own per-endpoint rate cards.
	//
	// Its rank places it above a third-party catalog and below anything measured
	// against this deployment, but note that ApplyGatewayRates does NOT go
	// through claim(): it runs after Interrogate has finished merging, and its
	// rule is "adopt only when it LOWERS the value", which rank cannot express.
	// A gateway window therefore overrides even an OriginProbe one — deliberately,
	// because the probe measures what the model supports while the gateway
	// reports what the endpoint it routes to will actually accept, and the
	// smaller of the two is the one a reserve must be sized against.
	OriginGateway Origin = "gateway"
	OriginRunner  Origin = "runner"
	OriginProbe   Origin = "probe"
	OriginConfig  Origin = "config"
)

// rank orders origins for the merge. A higher rank overwrites a lower one.
// The key judgement is OriginProbe > OriginCatalog: the catalog describes the
// model in the abstract, the probe describes *this deployment*. A vLLM started
// without --enable-auto-tool-choice genuinely cannot tool-call even though the
// model card says it can.
func (o Origin) rank() int {
	switch o {
	case OriginHF:
		return 1
	case OriginCatalog:
		return 2
	case OriginGateway:
		return 3
	case OriginRunner:
		return 4
	case OriginProbe:
		return 5
	case OriginConfig:
		return 6
	default:
		return 0
	}
}

// Severity classifies a Finding for display and for the wizard's exit code.
type Severity string

const (
	SeverityInfo  Severity = "info"
	SeverityWarn  Severity = "warn"
	SeverityError Severity = "error"
)

// Finding is one thing the operator should know: a corrected base URL, a
// capability the deployment doesn't have, a model the provenance gate will
// drop, a disagreement between the catalog and reality. Findings are the
// wizard's explanation of itself — every non-obvious conclusion produces one.
type Finding struct {
	Severity Severity `json:"severity"`
	Model    string   `json:"model,omitempty"` // empty = backend-wide
	Summary  string   `json:"summary"`
	Detail   string   `json:"detail,omitempty"`
	// Hint is the concrete next action, when there is one ("pass
	// --enable-auto-tool-choice", "declare source: hf:org/model").
	Hint string `json:"hint,omitempty"`
}

func (f Finding) String() string {
	var b strings.Builder
	b.WriteString(strings.ToUpper(string(f.Severity)))
	b.WriteString(": ")
	if f.Model != "" {
		b.WriteString(f.Model)
		b.WriteString(": ")
	}
	b.WriteString(f.Summary)
	if f.Detail != "" {
		b.WriteString(" — ")
		b.WriteString(f.Detail)
	}
	if f.Hint != "" {
		b.WriteString("\n    hint: ")
		b.WriteString(f.Hint)
	}
	return b.String()
}

// Evidence is one fingerprint signal and what it returned. Kept in the report
// so "why did you decide this is vLLM" is answerable without a re-run.
type Evidence struct {
	Signal string `json:"signal"`
	URL    string `json:"url"`
	Status int    `json:"status,omitempty"`
	Detail string `json:"detail,omitempty"`
	Err    string `json:"err,omitempty"`
}

// EndpointResult is one row of the endpoint-support matrix.
type EndpointResult struct {
	Probed  bool   `json:"probed"`
	OK      bool   `json:"ok"`
	Status  int    `json:"status,omitempty"`
	Latency string `json:"latency,omitempty"`
	Err     string `json:"err,omitempty"`
}

func (e EndpointResult) mark() string {
	switch {
	case !e.Probed:
		return "-"
	case e.OK:
		return "yes"
	default:
		return "no"
	}
}

// Endpoints is the "what does this backend actually implement" answer. Two
// change what the node does: Responses (→ llm.openai.translate_responses_to_chat)
// and StreamUsage (a false here means the backend fails the node's startup
// usage gate — it can't be served).
type Endpoints struct {
	// Model is the model id the matrix probed with (endpointRepresentative's
	// pick). Recorded because a later per-model failure has to be read against
	// it: the same model answering a plain completion here and then failing one
	// seconds later is a backend that degraded mid-run, not a model that turned
	// out not to serve chat.
	Model string `json:"model,omitempty"`

	Models          EndpointResult `json:"models"`
	ChatCompletions EndpointResult `json:"chat_completions"`
	ChatStream      EndpointResult `json:"chat_stream"`
	Responses       EndpointResult `json:"responses"`
	ResponsesStream EndpointResult `json:"responses_stream"`
	Embeddings      EndpointResult `json:"embeddings"`

	// ResponsesMissing names each probed chat model whose POST /responses
	// answered 404/405/501. A gateway can expose the route for some models
	// only (Tinfoil's per-enclave path allowlist leaves it out for
	// llama3-3-70b), and the node's boot check (llm.VerifyResponsesRoutes)
	// asks every declared model, so one name here is a node that refuses to
	// start unless it translates.
	ResponsesMissing []string `json:"responses_missing,omitempty"`

	// StreamUsage is true when a streaming chat request with
	// stream_options.include_usage=true came back with a usage object the node
	// can bill from. nil = not probed. False means this backend will FAIL the
	// node's startup usage probe (it forces the field and refuses to boot
	// without a usable usage chunk).
	//
	// The implication runs one way only. False predicts a boot failure; true
	// does NOT predict a boot success, because the probe here and the gate do
	// not send the same body: chatBodyPolicy caps the probe at max_tokens:1
	// while llm.VerifyUsageReporting deliberately sends no cap at all, so the
	// gate runs a full generation against llm.UsageProbeTimeout that this row
	// never times. A reasoning model answering "ping" with several hundred
	// tokens on a slow first pass fails the gate with this row green. Don't
	// widen the claim without making the two bodies match.
	StreamUsage *bool `json:"stream_usage,omitempty"`
	// StreamOptionsAccepted is false when the upstream rejected the
	// stream_options field outright (some strict gateways 400 on unknown
	// top-level keys), which is the other reason to turn injection off.
	StreamOptionsAccepted *bool `json:"stream_options_accepted,omitempty"`
	// ChatStreamDone / ResponsesStreamDone record whether the upstream
	// terminates a stream with the `[DONE]` sentinel. Informational: the node
	// tolerates both, but the native-Responses `[DONE]` is what makes the
	// receipt-before-DONE ordering matter on the tool-loop path.
	ChatStreamDone      *bool `json:"chat_stream_done,omitempty"`
	ResponsesStreamDone *bool `json:"responses_stream_done,omitempty"`

	// ResponsesInconclusive is set when the /v1/responses probe failed in a way
	// that says nothing about whether the endpoint exists — a 5xx, an HTML
	// error page, a transport error, or a 400 (which means the route DID parse
	// the request and merely disliked its contents). Only 404/405/501 is
	// evidence of "not implemented". Without this distinction a single stray
	// gateway error silently flips translate_responses_to_chat on, which costs
	// previous_response_id and the reasoning knob for every client.
	ResponsesInconclusive bool `json:"responses_inconclusive,omitempty"`
}

// Reasoning is a model's probed/declared reasoning capability, mirroring
// config.ModelReasoningConfig.
type Reasoning struct {
	Supported      bool     `json:"supported"`
	AllowedEfforts []string `json:"allowed_efforts,omitempty"`
	DefaultEffort  string   `json:"default_effort,omitempty"`
}

// Pricing is USD per 1,000,000 tokens — the same unit as
// config.ModelPricing, so a catalog value lands in the YAML unconverted.
// CacheRead is a pointer because "omitted" (bill cached reads at the input
// rate) is meaningfully different from an explicit 0 (cached reads free).
type Pricing struct {
	Input     float64  `json:"input"`
	Output    float64  `json:"output"`
	CacheRead *float64 `json:"cache_read,omitempty"`
	// LongContext is the catalog's long-context (surcharge) tier when the model
	// declares one — xAI/Grok's context cliff: a prompt at/above the threshold
	// bills at the high rate set. nil when the model has no tier (flat pricing).
	LongContext *LongContextPricing `json:"long_context,omitempty"`
}

// LongContextPricing is the probe/plan-layer mirror of the high (long-context)
// tier: the prompt-token threshold plus the high rate set. CacheRead is a pointer
// so an absent catalog value stays distinct from an explicit 0 (free high-tier
// cached reads). Absent does NOT mean "no high-tier discount": when the base tier
// discounts cached reads, config.ModelPricing.resolved() carries that discount
// forward scaled by the input rate's step-up, so omitting it here yields the right
// rate rather than the flat high input rate.
type LongContextPricing struct {
	ThresholdTokens uint64   `json:"threshold_tokens"`
	Input           float64  `json:"input"`
	Output          float64  `json:"output"`
	CacheRead       *float64 `json:"cache_read,omitempty"`
}

// Model is everything the interrogation learned about one advertised model.
// Origins records, per field name, which layer won the merge — so the wizard
// can print "context_window 131072 (from runner)" and so a disagreement
// between layers is explainable.
type Model struct {
	ID string `json:"id"`

	ContextWindow    uint64     `json:"context_window,omitempty"`
	MaxOutputTokens  uint64     `json:"max_output_tokens,omitempty"`
	InputModalities  []string   `json:"input_modalities,omitempty"`
	OutputModalities []string   `json:"output_modalities,omitempty"`
	ToolUse          *bool      `json:"tool_use,omitempty"`
	Reasoning        *Reasoning `json:"reasoning,omitempty"`
	MaxInputImages   uint64     `json:"max_input_images,omitempty"`

	// MaxConcurrency is how many requests the backend will ADMIT for this model
	// at once — running plus queued. Kronk publishes it today. 0 = no signal.
	//
	// It is not a `context:` field: the config key it sizes is
	// zs.models[<id>].max_active_tickets, a sibling of `context:`.
	MaxConcurrency uint64 `json:"max_concurrency,omitempty"`

	// CachedTokens is true when the upstream reported
	// usage.prompt_tokens_details.cached_tokens — i.e. when setting a
	// cache_read_rate would actually do anything. nil = not probed.
	CachedTokens *bool `json:"cached_tokens,omitempty"`

	// The fields below are raw observations of THIS probe run, not merged
	// values: they never go through claim() and never appear in Origins. They
	// exist because a single boolean per capability collapses distinctions the
	// operator needs — "the backend took my tools[]" and "the model actually
	// emitted a tool call" are different facts with different fixes, and a
	// deployment can emit reasoning without accepting the reasoning_effort knob.
	// ToolUse / Reasoning stay the merged, config-shaped verdicts.

	// ChatProbeFailed is set when this model's plain-completion probe failed at
	// the SERVER level (a 5xx or a non-JSON error body). It is recorded rather
	// than acted on, because one model failing that way and every model failing
	// that way are different events — see reconcileChatProbeFailures.
	ChatProbeFailed string `json:"chat_probe_failed,omitempty"`
	// ChatProbeNoAnswer is why this model's plain-completion probe got no
	// answer at all — a reset, a refused connection, or the probe timeout.
	// Kept apart from ChatProbeFailed because serverErrored() answers false for
	// a transport error by construction, so without a field of its own the
	// failure left no trace anywhere: no finding, no capability rows, and a
	// model that reconcileChatProbeFailures then counted as healthy. The two
	// are also different evidence — a 5xx came from something that read the
	// request, a dropped connection says nothing about the model — which is why
	// a no-answer model can never reach the Embedding verdict.
	ChatProbeNoAnswer string `json:"chat_probe_no_answer,omitempty"`
	// ChatResponseHeader is the headers of this model's plain completion when
	// it succeeded; nil when it was not sent or failed. The daemon refuses a
	// successful xAI response by its headers (llm.HeaderRefusal), so this is
	// what lets doctor give the same verdict without another paid request.
	// Not serialized: it is upstream metadata, not a capability.
	ChatResponseHeader http.Header `json:"-"`

	// ToolsAccepted is true when the backend accepted a tools[] request at all.
	// This is what context.tool_use advertises, so ToolUse mirrors it.
	ToolsAccepted *bool `json:"tools_accepted,omitempty"`
	// ToolUseUndetermined is why the tool probe reached NO verdict — a 5xx, an
	// HTML error page, a transport error, a timeout. Empty whenever the probe
	// did reach one, either way.
	//
	// Declining to record a verdict from an untrustworthy response is the right
	// call and the reason ToolsAccepted stays nil. But nil also means "never
	// probed", and the two render identically as an absent row, so the operator
	// sees a model with no tool information and no reason for it — while the
	// Responses A/B silently skips itself downstream for want of a tool-capable
	// model. This field is what lets a caller say which nil it is holding.
	ToolUseUndetermined string `json:"tool_use_undetermined,omitempty"`
	// ToolCallsEmitted is true when a probe response actually carried
	// tool_calls. False alongside ToolsAccepted true is the signature of a
	// runtime with no tool-call parser (vLLM without --tool-call-parser).
	ToolCallsEmitted *bool `json:"tool_calls_emitted,omitempty"`
	// ToolCallsUndetermined is why ToolCallsEmitted was left nil despite the
	// backend accepting the request — the response was cut short at the probe's
	// output cap, so the model may have been about to call. Withholding the
	// verdict is right; withholding it silently is what leaves a tool-capable
	// model with no emission row and the Responses A/B running unforced.
	ToolCallsUndetermined string `json:"tool_calls_undetermined,omitempty"`
	// ToolCallMarkupLeak is true when the backend returned the model's native
	// tool-call markup as visible content rather than parsing it. It is the
	// CONCLUSIVE form of ToolCallsEmitted:false — the model did ask for the
	// tool, so this is a deployment defect (a missing --tool-call-parser),
	// not the model declining to call. Absent when nothing leaked; never set
	// false, since absence of markup proves nothing.
	ToolCallMarkupLeak *bool `json:"tool_call_markup_leak,omitempty"`
	// ForcedToolChoiceAccepted is true when the backend did not error on the
	// tool_choice:"required" FORM. It says nothing about whether the forcing
	// took effect — see ForcedToolChoice, which is the stronger claim.
	ForcedToolChoiceAccepted *bool `json:"forced_tool_choice_accepted,omitempty"`
	// ForcedToolChoice is true when tool_choice:"required" actually FORCED a
	// call — the probe asked something that warranted no tool and got one
	// anyway. It is deliberately not "the request returned 2xx": a backend can
	// accept the field and ignore it (z.ai does), which is worse than rejecting
	// it because the client gets a plain answer instead of an error.
	//
	// Read it with ForcedToolChoiceAccepted: false+false means the form is
	// refused, false+true means it is silently ignored. Nil where the probe
	// could not tell.
	ForcedToolChoice *bool `json:"forced_tool_choice,omitempty"`
	// NamedToolChoice is true when tool_choice:{type:function,name:X} actually
	// forced a call. Probed ONLY when "required" was accepted and ignored,
	// because that is the one case where the answer changes the advice: the
	// obvious workaround for an ignored "required" is to name the function, and
	// on some runtimes that does not force either.
	//
	// Kronk is the case that motivated it: applyToolChoice implements "none"
	// (drop tools) and "function" (narrow tools to the named one) and no
	// "required" at all, so naming a function restricts the MENU without
	// constraining generation and the model still answers in prose. Nil means
	// unprobed or inconclusive — never assume the workaround works.
	NamedToolChoice *bool `json:"named_tool_choice,omitempty"`

	// ReasoningEmitted is true when a plain request (no reasoning_effort) came
	// back carrying reasoning content. Independent of the knob below: a vLLM
	// serving DeepSeek-R1 reasons natively while rejecting reasoning_effort.
	ReasoningEmitted *bool `json:"reasoning_emitted,omitempty"`
	// InlineReasoning is true when the baseline response carried its
	// chain-of-thought as a <think>-style block inside the visible content
	// channel instead of a structured reasoning field. Set only when observed —
	// its absence is not evidence of the well-behaved case.
	InlineReasoning *bool `json:"inline_reasoning,omitempty"`
	// ReasoningEffortAccepted is true when at least one reasoning_effort tier
	// was accepted.
	ReasoningEffortAccepted *bool `json:"reasoning_effort_accepted,omitempty"`
	// EffortsRefused lists the reasoning_effort tiers this deployment answered
	// with a structured 4xx — the ones a client selecting them would get a 400
	// for. Everything the probe sent falls into exactly one of three states, and
	// only this one is a rejection:
	//
	//	accepted   → Reasoning.AllowedEfforts
	//	refused    → here
	//	unanswered → neither (a 5xx, an HTML error page, a transport failure)
	//
	// A tier the ladder never reached is likewise in neither, which is the same
	// answer for the same reason: nothing was observed.
	//
	// Recorded directly rather than derived as "sent minus accepted", because
	// that subtraction is undefined exactly when it matters most. A ladder cut
	// short reaches no overall verdict, so AllowedEfforts is never populated —
	// and a subtraction against an empty accepted set turns every tier the probe
	// touched into a rejection, including ones it merely failed to reach. This
	// list stays true per tier no matter what happened to the rest of the run.
	EffortsRefused []string `json:"efforts_refused,omitempty"`

	// ImageRejection is the upstream's own message when an image content part
	// was refused, so "backend rejects image input" is never a bare assertion
	// the operator has to go and reproduce by hand.
	ImageRejection string `json:"image_rejection,omitempty"`

	// RejectsMaxTokens / RejectsTemperature record a backend that 4xx's on the
	// probe's own request shape rather than on the capability under test —
	// OpenAI's o-series and gpt-5 reject both ("use max_completion_tokens",
	// "temperature must be 1"). See retryWithoutRejectedParams.
	RejectsMaxTokens   *bool `json:"rejects_max_tokens,omitempty"`
	RejectsTemperature *bool `json:"rejects_temperature,omitempty"`

	// Embedding marks a model that serves embeddings, not chat/vision. The
	// node has no /v1/embeddings route, so such a model can't be served here
	// and is excluded from the generated catalog. Detected from the id and
	// confirmed when a basic chat probe fails the way an embedding backend
	// does (a server error rather than a structured rejection).
	Embedding bool `json:"embedding,omitempty"`

	// Source is the provenance pointer ("hf:org/model"), and Provenance says
	// whether the model passes the node's always-on gate as configured.
	Source     string `json:"source,omitempty"`
	Provenance string `json:"provenance,omitempty"` // "frontier" | "source" | "derived" | "fails"

	// Quantization / Parameters are advisory taxonomy (config.CoordinatesConfig).
	Quantization string `json:"quantization,omitempty"`
	Parameters   uint64 `json:"parameters,omitempty"`
	Family       string `json:"family,omitempty"`

	// UpstreamCost is the catalog's list price for this model at its vendor —
	// what a passthrough operator PAYS. It is not what the node advertises;
	// the wizard derives the advertised rate from it plus a margin.
	UpstreamCost *Pricing `json:"upstream_cost,omitempty"`
	// CatalogID is the models.dev key that matched, for traceability.
	CatalogID string `json:"catalog_id,omitempty"`

	// ImageModel marks a dedicated image-generation model — detected from an
	// image-bearing output_modalities (or an image_price) on the /v1/models
	// entry (xAI). Such a model is served via the openai_passthrough image
	// backend (image_llm + a per-model image: block), NOT as a chat model, so
	// the wizard routes it out of the chat catalog.
	ImageModel bool `json:"image_model,omitempty"`
	// ImageUpstreamCostUSD is the per-image list price the operator PAYS the
	// upstream (image_price / 1e10) when the entry carried one; 0 = unknown
	// (the wizard prompts for a rate). The wizard derives the advertised
	// image_rate from it plus a margin.
	ImageUpstreamCostUSD float64 `json:"image_upstream_cost_usd,omitempty"`

	// Unsupported marks a model whose output modality the node has no route for
	// (e.g. video / audio). Like an embedding model it is excluded from the
	// catalog and the provenance gate — quietly, with a single info note rather
	// than a per-model error. UnsupportedReason names the modality.
	Unsupported       bool   `json:"unsupported,omitempty"`
	UnsupportedReason string `json:"unsupported_reason,omitempty"`

	// Incompatible marks a model the node could never serve for a reason that
	// is not about output modality — an asynchronous batch endpoint, or a
	// meta-router with no quotable price. Excluded exactly like Unsupported
	// (quietly, one info note, never provenance-gated); the separate field
	// exists so the note can state the real reason. IncompatibleReason is
	// display-ready prose.
	Incompatible       bool   `json:"incompatible,omitempty"`
	IncompatibleReason string `json:"incompatible_reason,omitempty"`

	Origins map[string]Origin `json:"origins,omitempty"`

	// catalogSaidToolUse remembers the catalog's tool_call claim even after a
	// probe overwrites ToolUse, so a probe verdict of false can say "the model
	// can do this, your deployment can't" instead of just "no". Unexported —
	// it's reasoning state, not report output.
	catalogSaidToolUse bool

	// catalogEfforts is the effort taxonomy the catalog published for this
	// model, kept separately because the probe replaces Reasoning wholesale.
	// It bounds the ladder probeReasoning walks: the catalog knows which tiers
	// the model documents, the probe knows which of those this deployment
	// actually takes. Empty when no catalog entry matched, or when the entry
	// named no effort option — both mean "no bound", not "no tiers".
	catalogEfforts []string

	// params is the request shape the sub-probes must use for this model,
	// learned once by probeModel's basic probe. Unexported — it's how the
	// probe talks to the backend, not something the operator configures.
	params paramPolicy
}

// origin returns the recorded origin for a field, or OriginNone.
func (m *Model) origin(field string) Origin {
	if m.Origins == nil {
		return OriginNone
	}
	return m.Origins[field]
}

// setOrigin records field provenance, creating the map on first use.
func (m *Model) setOrigin(field string, o Origin) {
	if m.Origins == nil {
		m.Origins = map[string]Origin{}
	}
	m.Origins[field] = o
}

// summaryModelLimit caps how many models Summary prints in full. Chosen so a
// self-hosted backend (a handful of models) is never truncated while a gateway
// can't push the findings off screen.
const summaryModelLimit = 30

// UnservableAsChat is the shared predicate behind every "this is not a chat
// candidate" gate — the chat capability probes, the provenance resolver, the
// active-probe target list, and the wizard's picker. It exists so a new
// exclusion reason is added in ONE place: those sites previously spelled the
// disjunction out by hand, and a term added to three of four is a silent hole
// (a model chat-probed, provenance-gated, and offered that no route can serve).
//
// Embedding is deliberately NOT part of it. Some callers still chat-probe an
// embedding model on purpose, to confirm the id-substring classification with
// a real rejection rather than trusting the name.
func (m *Model) UnservableAsChat() bool {
	return m.ImageModel || m.Unsupported || m.Incompatible
}

// claim reports whether a value from origin o may overwrite the current value
// of field, and records the origin when it may. Equal ranks lose to the
// incumbent, so within a layer the first writer wins.
func (m *Model) claim(field string, o Origin) bool {
	if o.rank() <= m.origin(field).rank() {
		return false
	}
	m.setOrigin(field, o)
	return true
}

// Report is the machine-readable result of one interrogation. It is the
// `--report` payload and the input the wizard renders config from.
type Report struct {
	Target       string  `json:"target"`
	ResolvedBase string  `json:"resolved_base_url"`
	Runtime      Runtime `json:"runtime"`
	Version      string  `json:"runtime_version,omitempty"`
	Provider     string  `json:"llm_provider"`
	ProbeMode    Mode    `json:"probe_mode"`
	ActiveCalls  int     `json:"active_calls"`
	GeneratedAt  string  `json:"generated_at,omitempty"`

	Endpoints Endpoints  `json:"endpoints"`
	Models    []Model    `json:"models"`
	Evidence  []Evidence `json:"evidence,omitempty"`
	Findings  []Finding  `json:"findings,omitempty"`

	// SuggestedMaxActiveTickets is a concurrency hint when the runtime
	// publishes its own slot count (llama.cpp's /props.total_slots). 0 = no
	// signal; the wizard falls back to the config default.
	SuggestedMaxActiveTickets int `json:"suggested_max_active_tickets,omitempty"`

	// ResponsesPaths is the two-turn tool round-trip run down both the native
	// /v1/responses route and the node's responses→chat translator — the
	// empirical answer to llm.openai.translate_responses_to_chat. nil = not
	// run (passive mode, --no-ab, or no tool-capable model to run it with).
	ResponsesPaths *ResponsesPathComparison `json:"responses_paths,omitempty"`
}

// Model returns the entry for id, or nil.
func (r *Report) Model(id string) *Model {
	for i := range r.Models {
		if r.Models[i].ID == id {
			return &r.Models[i]
		}
	}
	return nil
}

// TranslateResponsesToChat is the value llm.openai.translate_responses_to_chat
// should take: emulate the Responses API only when the upstream doesn't
// implement it. When the endpoint wasn't probed at all we fall back to the
// runtime's known default rather than guessing from silence — llama-server has
// no /v1/responses, recent LM Studio does.
// An inconclusive probe is treated as no probe at all, for the same reason:
// guessing "emulate" from a 5xx costs real capability against a backend that
// implements the endpoint perfectly well.
// When the two-turn A/B ran it wins outright: it exercises both routes end to
// end, including the tool-result resubmission where a strict upstream actually
// breaks, while the endpoint matrix only establishes that a trivial no-tools
// POST returned 2xx. A backend can serve plain /responses and still fall over
// on the first real tool round.
func (r *Report) TranslateResponsesToChat() bool {
	// Translation is one setting for every model, and a node with any model
	// lacking the route refuses to start without it, whatever the A/B (run
	// on one model) recommends.
	if len(r.Endpoints.ResponsesMissing) > 0 {
		return true
	}
	if r.ResponsesPaths != nil && r.ResponsesPaths.Recommend != nil {
		return *r.ResponsesPaths.Recommend
	}
	if r.Endpoints.Responses.Probed && !r.Endpoints.ResponsesInconclusive {
		return !r.Endpoints.Responses.OK
	}
	return r.Runtime == RuntimeLlamaCpp
}

// ReportsUsableStreamUsage reports whether a streaming request against this
// backend yielded a usage object the node could bill from. False means the
// node's startup usage-reporting gate will REJECT this backend — it forces
// stream_options.include_usage unconditionally and refuses to boot when no
// usage comes back. nil StreamUsage = not probed (passive/none mode), reported
// as true so a metadata-only run doesn't raise a false alarm.
//
// True is NOT the converse. It means "nothing here predicts a failure", not
// "the gate will pass" — see StreamUsage's godoc for the max_tokens gap that
// separates the two. Callers must not phrase a true as a boot guarantee.
func (r *Report) ReportsUsableStreamUsage() bool {
	if r.Endpoints.StreamOptionsAccepted != nil && !*r.Endpoints.StreamOptionsAccepted {
		return false
	}
	if r.Endpoints.StreamUsage != nil && !*r.Endpoints.StreamUsage {
		return false
	}
	return true
}

// HasErrors reports whether any finding is fatal to a working config.
func (r *Report) HasErrors() bool {
	for _, f := range r.Findings {
		if f.Severity == SeverityError {
			return true
		}
	}
	return false
}

// addFinding appends a finding, de-duplicating on (model, summary) so a probe
// that runs per-model doesn't emit the same backend-wide advice N times.
func (r *Report) addFinding(f Finding) {
	for _, existing := range r.Findings {
		if existing.Model == f.Model && existing.Summary == f.Summary {
			return
		}
	}
	r.Findings = append(r.Findings, f)
}

func (r *Report) addEvidence(e Evidence) { r.Evidence = append(r.Evidence, e) }

// sortModels puts Models in a stable order. Called once, immediately after the
// slice is built from a map, because abTarget resolves "the first tool-capable
// model" straight off it — the order is a precondition there, not only a way to
// keep `--report` output and the generated YAML reproducible.
func (r *Report) sortModels() {
	sort.Slice(r.Models, func(i, j int) bool { return r.Models[i].ID < r.Models[j].ID })
}

// JSON renders the report for --report.
func (r *Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// Summary renders the human-readable interrogation result the wizard prints
// before it starts asking questions.
func (r *Report) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Backend:   %s", r.Runtime)
	if r.Version != "" {
		fmt.Fprintf(&b, " %s", r.Version)
	}
	fmt.Fprintf(&b, "\nBase URL:  %s", r.ResolvedBase)
	if r.ResolvedBase != r.Target {
		fmt.Fprintf(&b, "   (corrected from %s)", r.Target)
	}
	fmt.Fprintf(&b, "\nProvider:  llm.provider: %s\n", r.Provider)

	b.WriteString("\nEndpoints:\n")
	rows := []struct {
		name string
		res  EndpointResult
	}{
		{"GET  /models", r.Endpoints.Models},
		{"POST /chat/completions", r.Endpoints.ChatCompletions},
		{"POST /chat/completions (stream)", r.Endpoints.ChatStream},
		{"POST /responses", r.Endpoints.Responses},
		{"POST /responses (stream)", r.Endpoints.ResponsesStream},
		{"POST /embeddings", r.Endpoints.Embeddings},
	}
	for _, row := range rows {
		fmt.Fprintf(&b, "  %-34s %-4s", row.name, row.res.mark())
		if row.res.Probed && !row.res.OK && row.res.Status != 0 {
			fmt.Fprintf(&b, "  (%d)", row.res.Status)
		}
		b.WriteString("\n")
	}
	if r.Endpoints.StreamUsage != nil {
		fmt.Fprintf(&b, "  %-34s %-4s\n", "streaming usage reported", yesNo(*r.Endpoints.StreamUsage))
	}

	fmt.Fprintf(&b, "\nModels (%d):\n", len(r.Models))
	for i, m := range r.Models {
		// An aggregator advertises hundreds of models (416 on OpenRouter), and
		// this block prints two lines each — enough to scroll the whole rest of
		// the report, including the findings, off the operator's screen before
		// the first question. The per-model detail is still in --json.
		if i >= summaryModelLimit {
			fmt.Fprintf(&b, "  ...and %d more (use --json for the full list)\n", len(r.Models)-summaryModelLimit)
			break
		}
		fmt.Fprintf(&b, "  %s\n", m.ID)
		var bits []string
		if m.ContextWindow > 0 {
			bits = append(bits, fmt.Sprintf("ctx %d (%s)", m.ContextWindow, m.origin("context_window")))
		}
		if m.MaxOutputTokens > 0 {
			bits = append(bits, fmt.Sprintf("max_out %d (%s)", m.MaxOutputTokens, m.origin("max_output_tokens")))
		}
		if m.ToolUse != nil {
			bits = append(bits, fmt.Sprintf("tools %s (%s)", yesNo(*m.ToolUse), m.origin("tool_use")))
		}
		if m.Reasoning != nil {
			bits = append(bits, fmt.Sprintf("reasoning %s (%s)", yesNo(m.Reasoning.Supported), m.origin("reasoning")))
		}
		if len(m.InputModalities) > 0 {
			bits = append(bits, fmt.Sprintf("in [%s] (%s)", strings.Join(m.InputModalities, " "), m.origin("input_modalities")))
		}
		if m.MaxConcurrency > 0 {
			bits = append(bits, fmt.Sprintf("admits %d (%s)", m.MaxConcurrency, m.origin("max_concurrency")))
		}
		if m.UpstreamCost != nil {
			bits = append(bits, fmt.Sprintf("list $%.4g/$%.4g per 1M", m.UpstreamCost.Input, m.UpstreamCost.Output))
		}
		if len(bits) > 0 {
			fmt.Fprintf(&b, "      %s\n", strings.Join(bits, ", "))
		}
	}

	if len(r.Findings) > 0 {
		b.WriteString("\nFindings:\n")
		for _, f := range r.Findings {
			for _, line := range strings.Split(f.String(), "\n") {
				fmt.Fprintf(&b, "  %s\n", line)
			}
		}
	}
	return b.String()
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func boolPtr(b bool) *bool { return &b }

func fmtLatency(d time.Duration) string { return d.Round(time.Millisecond).String() }
