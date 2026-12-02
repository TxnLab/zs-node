/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package llm is the provider-agnostic seam the server hands plaintext
// OpenAI JSON to. The first concrete implementation is a passthrough to an
// OpenAI-compatible HTTP endpoint; future implementations can wrap
// jetify-com/ai, langchaingo, or direct provider SDKs without changing the
// handler layer.
package llm

import "context"

// FrameEmitter is invoked once per SSE `data:` payload (the JSON chunk that
// would appear after `data: ` on the wire). Implementations return an error
// to abort streaming; callers should propagate.
type FrameEmitter func(frame []byte) error

// Provider abstracts one OpenAI-compatible backend. All inputs/outputs are
// raw JSON bytes to avoid round-tripping through intermediate Go structs on
// the hot path; the node is semantically a transparent service.
type Provider interface {
	ChatCompletion(ctx context.Context, req []byte) ([]byte, error)
	ChatCompletionStream(ctx context.Context, req []byte, emit FrameEmitter) error

	Response(ctx context.Context, req []byte) ([]byte, error)
	ResponseStream(ctx context.Context, req []byte, emit FrameEmitter) error

	ListModels(ctx context.Context) ([]byte, error)
	GetModel(ctx context.Context, id string) ([]byte, error)

	// DiscoveredModels returns metadata the runtime exposes about the
	// models it serves — context window, max output tokens, modalities.
	// Returns (nil, nil) for providers whose runtime has nothing to
	// expose beyond what /v1/models already shows; the details handler
	// then falls back to the operator-supplied config map. This is also
	// the node's upstream-liveness probe: a non-nil error means the
	// backend is unreachable. Implementations do NOT cache — the
	// server-side llm.HealthMonitor calls this on a fixed cadence and
	// serves the (cached) result to per-request consumers, so a fresh
	// view each call is exactly what it wants.
	DiscoveredModels(ctx context.Context) (map[string]DiscoveredModel, error)
}

// DiscoveredModel mirrors the runtime-discoverable subset of
// inject.OperatorDetailsModel — context window, output cap, modalities,
// and (where the runner exposes it) reasoning + tool use. Pricing is
// intentionally absent — local runtimes don't price; the operator
// declares pricing in config and the details handler always overlays it
// on top of discovery. Tags are absent too: no runner advertises content
// labels, so they are operator-config-declared only.
type DiscoveredModel struct {
	ContextWindow    uint64
	MaxOutputTokens  uint64
	InputModalities  []string
	OutputModalities []string

	// Reasoning / ToolUse are populated only by runners that publish
	// capability metadata (LM Studio today). nil means "the runner said
	// nothing" — the merge in Server.advertisedModels then falls back to
	// operator config. A non-nil ToolUse of false is an explicit "does
	// not tool-call", distinct from nil.
	Reasoning *DiscoveredReasoning
	ToolUse   *bool

	// Quantization / Parameters are runner-reported model taxonomy (LM Studio's
	// /api/v1/models exposes quantization + params_string; other runners leave
	// these zero). They feed the lean ModelCoordinates assembled in
	// Server.advertisedModels — config wins, the runner fills gaps. The runner's
	// `architecture` ("qwen2") is deliberately NOT captured: it is far coarser
	// than a family key ("qwen/qwen2.5-7b"), would mix sizes if grouped on, and
	// (as a "declared" value) would override the client's better name-parsed
	// family — so Family comes from config, HF Hub (deep path), or the client
	// parser, never the runner. "" / 0 = the runner said nothing.
	Quantization string
	Parameters   uint64

	// MaxConcurrency is the largest number of requests the runner will ADMIT
	// for this model at once — running plus queued, not just the execution
	// slots. 0 means the runner said nothing. Kronk today, from its per-model
	// model_config.admission-capacity.
	//
	// Consumed by `zs-node init` (to size zs.max_active_tickets) and
	// `zs-node doctor` (to report drift), and deliberately by NOTHING on the
	// serving path. The ticket store must keep reading the operator's declared
	// cap: MaxActiveTicketsFor feeds policyModelFor -> PolicyHash -> the
	// config_hash advertised on /v1/zs/details, so deriving the cap live would
	// flip the advertised policy fingerprint whenever the backend's own config
	// moved or a discovery blip made this fall back to 0.
	MaxConcurrency uint64

	// Source is a runner-derived canonical source pointer
	// ("hf:org/model[@revision]") — the same shape an operator declares as
	// zs.models[id].source. Populated only by runners that know which public
	// artifact their weights came from (Kronk today, from the org/repo layout
	// of its models directory); "" means the runner said nothing.
	//
	// It exists because a runtime whose ids don't name the artifact they serve
	// produces provenance the gate cannot check — and neither of Kronk's two id
	// shapes does. A bare GGUF file stem ("Qwen3-8B-Q8_0", up to v1.31.3) is
	// silently dropped from the advertised catalog; a canonical
	// "<org>/<file stem>" ("unsloth/Qwen3-8B-Q8_0", v1.31.4+) is worse, since it
	// LOOKS like an HF org/repo pair and so gets admitted on a derived ref for a
	// repo that does not exist. Either way the operator would have to hand-write
	// a source for every model. Operator config always wins — this only fills
	// the gap. Trust is unchanged either way: a source is operator-
	// ATTESTED, never proven (see internal/provenance), and a runner-derived
	// ref is attested by the operator's own on-disk layout.
	Source string
}

// WeightsIntegrityReporter is an OPTIONAL provider capability: a runtime that
// can name the weights artifact it loaded for a model, and its content digest.
// Providers that can't say implement nothing and callers type-assert.
//
// It is deliberately NOT part of Provider and deliberately NOT folded into
// DiscoveredModel, because its call cadence is the opposite of discovery's.
// DiscoveredModels is re-probed by llm.HealthMonitor on a fixed tick (it doubles
// as the liveness signal), and on Kronk this surface is management-gated — so
// riding along would add a fourth admin-token fetch per tick, in exchange for
// re-reading a value that changes only when the operator swaps a file and
// restarts. Server.ComputeWeightsDigests calls this ONCE at startup, matching
// the lifetime of the weights snapshot it feeds.
//
// The staleness that buys is real but pre-existing: every weights digest the
// node advertises is a startup snapshot, so an operator who swaps weights
// without restarting advertises the old digest regardless of provider.
type WeightsIntegrityReporter interface {
	// WeightsIntegrity returns per-model-id integrity as the runtime reports it.
	// A model the runtime knows nothing about is simply absent from the map —
	// callers read that as "no signal" and fall back to config. An error means
	// the surface was unreachable (auth, network); callers degrade rather than
	// fail, since the digest is advisory and must never block boot.
	WeightsIntegrity(ctx context.Context) (map[string]ModelWeightsIntegrity, error)
}

// Unwrapper is implemented by transparent Provider decorators so callers can
// discover optional capabilities on the concrete provider they wrap. Keep
// optional capabilities off Provider itself: most backends cannot implement
// them, and decorating a provider must not erase the ones that can.
type Unwrapper interface {
	Unwrap() Provider
}

// maxProviderUnwrapDepth bounds the Unwrapper walk. Real decorator stacks are
// one deep (translatingProvider); the bound exists so a malformed or cyclic
// third-party decorator degrades to "capability unavailable" instead of hanging
// startup, which is why exceeding it returns not-found rather than panicking.
const maxProviderUnwrapDepth = 8

// providerInChain finds the first provider in p's decorator chain that
// satisfies T, so every "is this capability / is this decorator present"
// question walks the chain the same way and shares the one depth bound.
func providerInChain[T any](p Provider) (T, bool) {
	var zero T
	for range maxProviderUnwrapDepth {
		if p == nil {
			return zero, false
		}
		if match, ok := p.(T); ok {
			return match, true
		}
		wrapper, ok := p.(Unwrapper)
		if !ok {
			return zero, false
		}
		p = wrapper.Unwrap()
	}
	return zero, false
}

// WeightsIntegrityReporterOf resolves the optional integrity capability
// through transparent provider wrappers, degrading to "capability unavailable"
// past maxProviderUnwrapDepth.
func WeightsIntegrityReporterOf(p Provider) (WeightsIntegrityReporter, bool) {
	return providerInChain[WeightsIntegrityReporter](p)
}

// TranslatesResponses reports whether p emulates /v1/responses on top of chat
// completions — i.e. whether WrapWithResponsesTranslation is anywhere in its
// chain.
//
// Ask the provider, never `llm.openai.translate_responses_to_chat`. That knob
// is one of the inputs buildProvider uses to decide, and it is not consulted at
// all for `provider: local` and `provider: vertexai`, which are wrapped
// unconditionally because their upstreams have no Responses surface. A caller
// keying off the knob therefore concludes "not translating" on exactly the two
// backends that always are. The knob stays authoritative for what it actually
// is: the operator's setting, which is what buildProvider reads and what doctor
// compares its probe against.
func TranslatesResponses(p Provider) bool {
	_, ok := providerInChain[*translatingProvider](p)
	return ok
}

// ModelWeightsIntegrity is one model's weights artifact as the serving runtime
// reports it: the content digest, and whether the runtime claims to have
// verified that digest against the bytes on its own disk.
//
// Verified is the whole value of the report and the caller MUST gate on it.
// Without it the digest is typically just the runtime echoing the pointer it
// downloaded from — a claim about the registry, not about the local file — and
// advertising that as a weights digest would be circular: it would agree with
// the registry by construction, including on a node serving something else.
type ModelWeightsIntegrity struct {
	// Digest is the artifact's content digest, "sha256:<hex>" — the same
	// primitive config.ComputeWeightsDigest emits for a single file, so a
	// runtime-reported digest and a node-hashed one are directly comparable
	// across operators (and against a registry's published digests).
	Digest string
	// Filename is the artifact's local name, for operator-facing diagnostics
	// ONLY. It is NOT an identity: runtimes rename on download (Kronk stores
	// HF's "mmproj-F16.gguf" under the weights file's own stem), so anything
	// matching on it will report false mismatches on honest nodes.
	Filename string
	// Verified is the runtime's claim that it hashed the local file and got
	// Digest. False covers "never checked", "checked and the file changed
	// since", and "the runtime doesn't track this" — all of which make the
	// digest unusable, so callers treat them alike.
	Verified bool
	// Split reports that the model's weights arrive as several artifacts (a
	// multi-part GGUF), which is the shape of every model above HuggingFace's
	// 50GB per-file cap. Digest is ALWAYS empty when Split is set — the parts
	// are in Parts and minting the composite is the node's job, not the
	// provider's, so the digest scheme has one owner (config).
	Split bool
	// Parts carries a split set's per-artifact CONTENT digests, each
	// "sha256:<hex>", when Split is set and every part was reported verified
	// and well-formed. Empty otherwise — including for a split set with even
	// one unusable part, because a composite folded from a subset would be a
	// digest for weights nobody is serving.
	//
	// Content digests, never filenames: a runtime renames on download, so the
	// names are install-local while the contents are exactly what two operators
	// serving the same model have in common. config.ComputeSplitWeightsDigest
	// is what turns these into an advertisable digest.
	Parts []string
	// DeclaredShards is how many artifacts the set says it has, read from the
	// `-NNNNN-of-NNNNN` suffix the artifacts name themselves with. 0 means the
	// artifacts make no such claim, which is every ordinary single-file model.
	//
	// It exists because the count of parts REPORTED and the count the set
	// DECLARES are different facts, and only their disagreement reveals a
	// half-downloaded model. A pull that fetched 2 shards of 3 produces two
	// perfectly verified artifacts whose digests the registry really does
	// publish, so every other signal in the chain reads as healthy; the only
	// thing that contradicts it is the arity the files state about themselves.
	//
	// This is the ONE place a filename is read, and it is not an exception to
	// the rule above. That rule forbids matching a local name against a
	// registry's, because renaming makes that a false-mismatch generator. Here
	// the name is read only against ITSELF — a rename cannot make "of 3" true —
	// and the value crossing this boundary is an integer, not a name.
	DeclaredShards int
}

// DiscoveredReasoning mirrors inject.ModelReasoning for the discovery
// path: Supported plus, when the runner publishes an effort taxonomy,
// the allowed tiers and the runner's default. The merge in
// Server.advertisedModels copies these straight onto inject.ModelReasoning.
type DiscoveredReasoning struct {
	Supported      bool
	AllowedEfforts []string
	DefaultEffort  string
}
