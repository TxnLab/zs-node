/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/provenance"
)

// KronkProvider talks to an externally-running Kronk server
// (github.com/ardanlabs/kronk). Kronk links libllama in-process via yzma and
// builds its own OpenAI-compatible serving layer on top, so the chat /
// responses / streaming hot path is unchanged from OpenAIPassthrough — the
// only override is DiscoveredModels.
//
// Unlike llama-server, Kronk runs a real multi-model pool in one process
// (memory-budget admission, eviction, idle TTL), which is the gap the
// supervised local provider deliberately doesn't fill.
//
// Two things make a dedicated provider necessary rather than merely nice:
//
//  1. Kronk's /v1/models ids do not name the artifact they serve, and neither
//     of the two shapes it has used is checkable identity. Up to v1.31.3 they
//     were bare GGUF file stems ("Qwen3-8B-Q8_0"), which carry no identity at
//     all and the provenance gate drops wholesale. From v1.31.4 they are
//     canonical "<org>/<file stem>" ("unsloth/Qwen3-8B-Q8_0"), which is worse
//     than nothing under openai_passthrough: it LOOKS like an HF org/repo pair,
//     so the id-shape inference derives a well-formed ref for a repo that does
//     not exist (the repo is the file's parent directory, typically
//     "…-GGUF"), and that fails the gate OPEN. Kronk does know the artifact
//     each id came from — its models directory is laid out as
//     <org>/<repo>/<file>.gguf — so this provider reconstructs the HF ref and
//     publishes it as DiscoveredModel.Source. Operator config still wins.
//  2. Its native endpoints expose context window and capabilities that the
//     OpenAI-shaped /v1/models list does not.
//
// Like the LM Studio and llama.cpp providers, ListModels / GetModel are NOT
// overridden: the server synthesizes /v1/models from the advertised set, and
// Kronk's own list is already OpenAI-shaped for clients reading it directly.
//
// ChatCompletion / ChatCompletionStream are deliberately NOT overridden
// either. The llama.cpp provider wraps them only to rewrite llama-server's
// timings.cache_n into usage.prompt_tokens_details.cached_tokens; Kronk
// reports cached_tokens natively and emits no timings object at all, so that
// synthesis would be a no-op on every frame of the hot path.
//
// ResponseStream IS overridden, and is the one exception — see the method for
// why. It is not an inconsistency with the paragraph above: that one is about
// declining a rewrite the runtime doesn't need, this one is about a request
// mutation the runtime now requires to report usage at all.
type KronkProvider struct {
	*OpenAIPassthrough

	log *slog.Logger

	// mu guards the one-shot warn latches. Nothing else here is cached — see
	// fetchModelDetails.
	mu            sync.Mutex
	warnedNative  bool
	warnedCatalog bool
}

// kronkModelDetailWorkers bounds concurrent per-model detail lookups so a
// large model set doesn't open a burst of connections. Kronk's own launcher
// uses the same bound for the same call.
const kronkModelDetailWorkers = 8

func NewKronkProvider(base *OpenAIPassthrough, log *slog.Logger) *KronkProvider {
	if log == nil {
		log = slog.Default()
	}
	return &KronkProvider{
		OpenAIPassthrough: base,
		log:               log.With(slog.String("component", "kronk-provider")),
	}
}

// ResponseStream forces stream_options.include_usage=true before delegating,
// because Kronk made streaming usage opt-in on the Responses API in 1.30.3
// ("Responses API streams likewise omit final usage unless
// stream_options.include_usage is true").
//
// Without it the terminal response.completed carries no usage,
// extractResponsesUsage reports nothing, and the request settles on the
// frame-count estimate instead of authoritative token counts — silently, on
// every streaming Responses request. Kronk defaults to
// translate_responses_to_chat: false, so that is the live path for this
// provider, and the startup usage probe cannot catch it: the probe exercises
// chat streaming only.
//
// This lives here rather than in handleStreamable's injection block on purpose.
// That block is gated on kind == streamChat because the Responses API is
// specified not to use stream_options at all — OpenAI rejects unrecognized
// arguments, so injecting it there would break every non-Kronk Responses
// backend to fix one. Keep the blast radius at the runtime that needs it.
//
// The helper respects a caller-set value, so a client that deliberately opted
// out still gets what it asked for (and bills the estimated fallback, not
// zero). Fail-open on a malformed body: forwarding unchanged loses token
// fidelity, refusing loses the request.
func (p *KronkProvider) ResponseStream(ctx context.Context, req []byte, emit FrameEmitter) error {
	if augmented, _, err := inject.InjectStreamOptionsIncludeUsage(req); err == nil {
		req = augmented
	} else {
		p.log.Warn("kronk: stream_options.include_usage injection failed; "+
			"forwarding body unchanged (usage will fall back to the estimate)",
			slog.Any("err", err))
	}
	return p.OpenAIPassthrough.ResponseStream(ctx, req, emit)
}

// DiscoveredModels combines Kronk's OpenAI-shaped model list with two native
// endpoints, then fills in each model's context window.
//
// The liveness call is the OpenAI /models list, NOT the native one, and that
// split is load-bearing: Kronk's /kronk/* surface is management-gated under
// every KRONK_AUTHORIZATION_MODE except open, so treating a native fetch as the
// health signal would turn a Kronk-side auth setting into "this node advertises
// zero models and refuses every reserve" while chat kept working perfectly.
// Both native fetches are therefore soft failures that degrade to "the operator
// must declare source: by hand", logged once.
//
// Plain fetch-and-parse with no list-level caching — the server-side
// llm.HealthMonitor owns the discovery cadence and re-probes on its own tick.
func (p *KronkProvider) DiscoveredModels(ctx context.Context) (map[string]DiscoveredModel, error) {
	ids, native, catalog, err := p.fetchCatalogs(ctx)
	if err != nil {
		return nil, err
	}

	out := make(map[string]DiscoveredModel, len(ids))
	for _, id := range ids {
		nm, hasNative := native[id]
		entry, hasEntry := catalog.lookup(nm.OwnedBy, id)

		// Kronk's /v1/models lists embedding and reranker GGUFs alongside chat
		// models with nothing to tell them apart; the catalog's capability
		// flags do. Only skip on a positive signal — absent catalog metadata
		// must never silently un-advertise a model the operator priced.
		if hasEntry && (entry.Capabilities.Embedding || entry.Capabilities.Rerank) {
			continue
		}

		d := DiscoveredModel{
			InputModalities:  kronkInputModalities(entry.Capabilities, hasEntry, nm.HasProjection),
			OutputModalities: []string{"text"},
		}
		if hasEntry {
			d.Reasoning = &DiscoveredReasoning{Supported: entry.Capabilities.Reasoning}
			d.ToolUse = &entry.Capabilities.Tooling
			d.Parameters = uint64(max(entry.ParameterCount, 0))
		}
		if hasNative {
			d.Source = kronkSource(nm.OwnedBy, nm.ModelFamily, entry.Revision)
		}
		out[id] = d
	}

	// Gated on the native list having answered: the detail endpoint shares its
	// auth grant, so without it these would be N guaranteed failures per probe
	// tick. When it is unreachable every ContextWindow stays 0, which reads
	// downstream as "no cap declared" and hands sizing to operator config —
	// the same fallback as any other lookup failure here.
	if len(native) > 0 {
		p.fetchModelDetails(ctx, out)
	}
	return out, nil
}

// fetchCatalogs issues the three discovery calls in parallel and returns the
// servable id list plus whatever native metadata was reachable. Only a
// /models failure is fatal (it is the upstream-liveness signal); the two
// native fetches degrade to empty maps with a one-shot WARN.
func (p *KronkProvider) fetchCatalogs(ctx context.Context) (
	ids []string,
	native map[string]kronkNativeModel,
	catalog kronkCatalog,
	err error,
) {
	var (
		idsErr     error
		nativeErr  error
		catalogErr error
	)

	var wg sync.WaitGroup
	wg.Go(func() {
		raw, e := p.OpenAIPassthrough.getJSON(ctx, "/models")
		if e != nil {
			idsErr = e
			return
		}
		ids, idsErr = parseKronkModelIDs(raw)
	})
	wg.Go(func() {
		raw, e := p.OpenAIPassthrough.getJSON(ctx, "/kronk/models")
		if e != nil {
			nativeErr = e
			return
		}
		native, nativeErr = parseKronkNativeModels(raw)
	})
	wg.Go(func() {
		raw, e := p.OpenAIPassthrough.getJSON(ctx, "/kronk/catalog")
		if e != nil {
			catalogErr = e
			return
		}
		catalog, catalogErr = parseKronkCatalog(raw)
	})
	wg.Wait()

	if idsErr != nil {
		return nil, nil, kronkCatalog{}, idsErr
	}
	if nativeErr != nil {
		p.warnNativeOnce(nativeErr)
		native = nil
	}
	if catalogErr != nil {
		p.warnCatalogOnce(catalogErr)
		catalog = kronkCatalog{}
	}
	return ids, native, catalog, nil
}

// kronkModelDetail is the subset of GET /kronk/models/{id}'s model_config that
// the node reads. Every key there is hyphenated, not snake_cased.
//
// Signed, because these are numbers off a third-party wire: a negative reads as
// "absent" at every use site rather than wrapping into a huge uint64.
type kronkModelDetail struct {
	ContextWindow     int64 `json:"context-window"`
	NSeqMax           int64 `json:"nseq-max"`
	QueueDepth        int64 `json:"queue-depth"`
	AdmissionCapacity int64 `json:"admission-capacity"`
}

// kronkModelDetailResponse is what one detail fetch yields. It spans two levels
// of the payload on purpose: the sizing and concurrency numbers live under
// model_config (operator settings, hyphenated keys), while the quantization is
// a top-level property of the file itself.
type kronkModelDetailResponse struct {
	// Quantization is Kronk's rendering of the GGUF header's
	// general.file_type ("Q8_0", "Q4_K_M", "BF16", …), added in v1.31.x
	// alongside the raw file_type integer. Absent on any older Kronk, which is
	// why it merges independently of the model_config fields.
	Quantization string           `json:"quantization"`
	ModelConfig  kronkModelDetail `json:"model_config"`
}

// kronkUnknownQuantizationPrefix is the placeholder Kronk substitutes for a
// general.file_type integer its own lookup table doesn't cover
// ("unknown(41)", sdk/kronk/gguf/filetype.go). It means Kronk's table is older
// than the GGUF, so it describes the runtime rather than the model — and since
// DiscoveredModel.Quantization is advertised taxonomy, publishing it would make
// two operators serving identical bytes disagree purely on Kronk version. Read
// as "said nothing" instead.
const kronkUnknownQuantizationPrefix = "unknown("

// kronkQuantization normalizes the reported quantization, returning "" for
// anything that is not a real label the way every other "the runner said
// nothing" signal in this file does.
func kronkQuantization(raw string) string {
	q := strings.TrimSpace(raw)
	if strings.HasPrefix(q, kronkUnknownQuantizationPrefix) {
		return ""
	}
	return q
}

// admissionCapacity is how many requests Kronk will admit for this model at
// once — running plus queued. Once a request makes admission Kronk guarantees
// it runs (barring context cancellation), so this, not nseq-max, is the number
// the node's per-model ticket cap should match: capping at nseq-max would leave
// the queue that exists to hide slot-handoff latency permanently empty.
//
// 0 means the backend said nothing.
//
// The one subtlety is the middle rung: nseq-max alone does NOT imply the stock
// queue-depth of 2. An older Kronk that publishes no depth is making no claim
// about one, and guessing high here is the costly direction — a node admitting
// more than the backend will run has already opened the payer's escrow by the
// time the excess stalls or is rejected upstream. The charge is still zero and
// the escrow refunds in full, but the caller loses the round trip on a failure
// other callers' concurrency caused. Under-counting only costs routing
// opportunities. Same reasoning as the context-window doctrine on
// fetchModelDetails.
//
// The embedding/rerank "effective queue-depth 1" case never reaches this:
// DiscoveredModels drops those models on the catalog's capability flags before
// any detail lookup.
//
// These are operator SETTINGS, and the wizard/doctor design rests on that:
// verified live against a Kronk serving mtp-Qwen3.6-35B-A3B-Q8_0, where the
// reported capacity moved 2 -> 8 only because the operator restarted with
// nseq-max 4, and held steady otherwise. That stability is what makes it safe
// for `zs-node init` to freeze the number into config and for `zs-node doctor`
// to FAIL on a later disagreement. If a future Kronk starts deriving nseq-max
// from hardware, that check has to become a warning — a value the backend
// re-derives on its own would otherwise fail the exam for drift no operator
// caused.
//
// Note this is a WEAKER claim than "it never moves", and the difference is the
// same one fetchModelDetails documents for context-window: the whole response is
// a sizing analysis, so for an UNLOADED model these numbers are a
// recommendation, and nothing on the wire says whether the model is loaded. The
// value is stable across the life of a load and across restarts that don't
// change the setting — which is all the wizard needs, since it writes config an
// operator reviews. Do not promote it into anything the serving path reads.
func (d kronkModelDetail) admissionCapacity() uint64 {
	switch {
	case d.AdmissionCapacity > 0:
		return min(uint64(d.AdmissionCapacity), maxKronkAdmissionCapacity)
	case d.NSeqMax > 0 && d.QueueDepth > 0:
		if d.NSeqMax > maxKronkAdmissionCapacity/d.QueueDepth {
			return maxKronkAdmissionCapacity
		}
		return uint64(d.NSeqMax) * uint64(d.QueueDepth)
	case d.NSeqMax > 0:
		return min(uint64(d.NSeqMax), maxKronkAdmissionCapacity)
	default:
		return 0
	}
}

// maxKronkAdmissionCapacity bounds the reported capacity. It is an
// implausibility guard, not a policy limit — no GGUF runner admits a million
// concurrent requests for one model, and the negative-reads-as-absent rule on
// kronkModelDetail only closes the low end. Leaving the high end open lets the
// nseq-max × queue-depth product wrap, and the consumers narrow to int
// (`zs-node init`, `zs-node doctor`), so a wrapped value would surface as a
// negative max_active_tickets — a config the wizard writes and config.Load then
// refuses to load.
const maxKronkAdmissionCapacity = 1 << 20

// fetchModelDetails resolves each model's context window, admission capacity
// and quantization in place, live on every call, concurrency-bounded.
//
// It is deliberately NOT cached, despite the per-model detail endpoint being
// far more expensive than the list (~170ms vs ~1ms measured against a live
// Kronk).
//
// The precise reason matters, because the obvious version of it is wrong.
// Kronk does NOT re-derive a loaded model's window underneath you: once a model
// is loaded the window is locked in for the life of that load. What this
// endpoint returns is a **VRAM sizing analysis** (see the `vram` block beside
// `model_config`, whose `input.context_window` mirrors it), and that analysis
// is computed against current conditions — so for a model that is NOT loaded it
// is a recommendation, and the recommendation moves. The same model on a live
// server was observed reporting 65536 and then 4096 within one session with no
// config edit and no restart.
//
// The trap is that nothing on the wire says which of the two you are holding:
// neither /kronk/models nor this response carries a load-state flag (verified
// against a live server). And Kronk can evict on memory pressure and, when
// configured, idle TTL (idle expiry defaults off from v1.30.8), so a model that
// is loaded now may be reloaded later at a different size. A cache would
// therefore pin a number that was only ever a recommendation, and the
// stale direction that matters is the high one — advertising a window larger
// than the backend will actually serve means a payer reserves for a context the
// request then exceeds, i.e. a failure they already paid for. Under-advertising
// merely costs routing opportunities. So: pay the call.
//
// At ~170ms with kronkModelDetailWorkers in flight, even a few dozen models
// stay well inside llm.health_check.timeout; beyond that the failure mode is
// benign, because a lookup that misses the deadline leaves ContextWindow at 0
// and the details merge falls back to operator config — again the safe
// direction. Callers gate this on the native list having answered, since the
// detail endpoint shares its auth grant.
//
// The admission capacity rides the same body at zero extra cost. Its freshness
// story is different and simpler: nothing on the serving path reads it. Only
// `zs-node init` and `zs-node doctor` do, one shot each, so there is no stale
// value to pin — see DiscoveredModel.MaxConcurrency for why the daemon must
// keep out of it. Note the endpoint itself is not an inference call (it parses
// GGUF metadata and runs a VRAM estimate), so this fan-out consumes none of the
// capacity it is reporting.
//
// Every field is merged independently, and a body carrying one but not the
// other is normal rather than an error: a Kronk build predating either key
// still yields whatever it does publish.
func (p *KronkProvider) fetchModelDetails(ctx context.Context, models map[string]DiscoveredModel) {
	ids := slices.Collect(maps.Keys(models))
	if len(ids) == 0 {
		return
	}

	found := make([]kronkModelDetailResponse, len(ids))
	sem := make(chan struct{}, kronkModelDetailWorkers)

	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()

			detail, err := p.fetchModelDetail(ctx, id)
			if err != nil {
				p.log.Debug("kronk: model detail lookup failed; falling back to operator config",
					slog.String("model", id), slog.Any("err", err))
				return
			}
			found[i] = detail
		})
	}
	wg.Wait()

	for i, id := range ids {
		d := models[id]
		changed := false
		if cw := found[i].ModelConfig.ContextWindow; cw > 0 {
			d.ContextWindow = uint64(cw)
			changed = true
		}
		if c := found[i].ModelConfig.admissionCapacity(); c > 0 {
			d.MaxConcurrency = c
			changed = true
		}
		if q := kronkQuantization(found[i].Quantization); q != "" {
			d.Quantization = q
			changed = true
		}
		if changed {
			models[id] = d
		}
	}
}

// fetchModelDetail reads one model's detail payload: its model_config — Kronk's
// analysis defaults overlaid with the operator's model_config.yaml entry — plus
// the top-level quantization. The id is path-escaped because profile/extension
// model ids contain a slash and must stay a single path segment.
//
// An error means the fetch or the decode failed. An absent field is not an
// error: it comes back zero, which is what every caller already reads as "no
// signal, hand it to operator config".
func (p *KronkProvider) fetchModelDetail(ctx context.Context, id string) (kronkModelDetailResponse, error) {
	raw, err := p.OpenAIPassthrough.getJSON(ctx, "/kronk/models/"+url.PathEscape(id))
	if err != nil {
		return kronkModelDetailResponse{}, err
	}
	var detail kronkModelDetailResponse
	if err := json.Unmarshal(raw, &detail); err != nil {
		return kronkModelDetailResponse{}, err
	}
	return detail, nil
}

// kronkIntegrityStatusVerified is the only artifact status this provider will
// report a digest for. The others Kronk emits — "unverified", "stale",
// "unavailable" — all mean the tracked hash is not known to describe the file
// on disk right now, which is the only property that makes the digest worth
// advertising (see the Verified gate on ModelWeightsIntegrity).
const kronkIntegrityStatusVerified = "verified"

// kronkArtifactRoleWeights selects the model's own weight file out of the
// artifact list. The companion roles Kronk also reports ("projection" for the
// mmproj, "mtp" for a speculative-decode head) are real files the node could
// hash too, but they are not the model's identity — two operators serving the
// same weights with and without an mmproj must still agree on one digest, so
// folding companions in would manufacture a mismatch out of a deployment choice.
const kronkArtifactRoleWeights = "weights"

// kronkArtifactVerified is the per-artifact verdict — never the model-level
// rollup, which aggregates every artifact so a stale mmproj would suppress a
// perfectly good weights digest.
//
// An empty Status is accepted alongside the explicit "verified" because older
// Kronk builds carry the boolean and omit the string; a status that is present
// and says anything else ("unverified", "stale", "unavailable") means the
// tracked hash is not known to describe the file on disk right now.
//
// Extracted because the split branch asks the same question per part, and the
// two must not be able to disagree: a per-part rule that drifted from the
// single-file one would let a set be composited under a weaker test than the
// lone file next to it.
func kronkArtifactVerified(a kronkIntegrityArtifact) bool {
	return a.Verified && (a.Status == "" || a.Status == kronkIntegrityStatusVerified)
}

// WeightsIntegrity implements WeightsIntegrityReporter against Kronk's
// management-gated integrity surface (v1.30.3+, GET /kronk/models/integrity).
//
// The endpoint does not hash on demand — Kronk tracks a digest it verified
// earlier plus the file metadata it verified it at, and downgrades the status
// when that metadata moves. So a "verified" artifact is an attestation that the
// local file matched at a known time, not a live re-hash, which is exactly what
// the runtime_attested trust tier claims and no more.
//
// API-root-relative like the rest of the /kronk/* surface (see the package
// comment on getJSON vs getJSONAtHost). Errors propagate for the caller to
// degrade on: this shares the admin grant that gates /kronk/models, so on a
// node running any KRONK_AUTHORIZATION_MODE but `open` it is expected to fail,
// and it must be no more fatal than the native model list already is.
func (p *KronkProvider) WeightsIntegrity(ctx context.Context) (map[string]ModelWeightsIntegrity, error) {
	raw, err := p.OpenAIPassthrough.getJSON(ctx, "/kronk/models/integrity")
	if err != nil {
		return nil, err
	}
	return parseKronkIntegrity(raw)
}

// declaredShards reads how many artifacts a weight set says it has, from the
// `-NNNNN-of-NNNNN` suffix the files name themselves with. 0 when they make no
// such claim, which is every ordinary single-file model.
//
// The total every suffixed artifact AGREES on, so listing order cannot change
// the answer: a set holding shard 1 of 3 beside a stray file with no suffix
// still declares 3, because an artifact making no claim is skipped rather than
// counted as a dissenting one.
//
// A DISAGREEMENT reads as no claim at all. Two artifacts naming different
// totals are not a set — that is a runtime mixing two models' files, and
// guessing which total is right would turn a confused report into a confident
// one. Saying nothing lets the model fall back to the operator's declaration.
func declaredShards(artifacts []kronkIntegrityArtifact) int {
	total := 0
	for _, a := range artifacts {
		n, ok := shardArityOf(strings.TrimSpace(a.Filename))
		if !ok {
			continue
		}
		if total != 0 && total != n {
			return 0
		}
		total = n
	}
	return total
}

// shardArityOf reads the total from a `-NNNNN-of-NNNNN` split suffix.
//
// Anchored on the END of the name and on a known weights extension, so an
// ordinary model whose name merely contains digits and "of" cannot be read as a
// shard — a false positive there strips a legitimate model's weights digest.
//
// The fail-open direction is worth naming: a runtime that renames shards
// WITHOUT preserving the suffix reports no arity, and every check keyed on this
// is then inert for that runtime. Kronk preserves it (verified against a live
// two-shard pull); nothing forces another runtime to.
func shardArityOf(filename string) (int, bool) {
	m := shardSuffixRe.FindStringSubmatch(filename)
	if m == nil {
		return 0, false
	}
	total, err := strconv.Atoi(m[1])
	if err != nil || total <= 0 {
		return 0, false
	}
	return total, true
}

// shardSuffixRe matches the split suffix llama.cpp and Kronk both emit. The
// extension is matched case-insensitively and covers safetensors because the
// config side already hashes those sets, so a future reporter for another
// runtime does not silently fall through this.
var shardSuffixRe = regexp.MustCompile(`(?i)-\d{1,5}-of-(\d{1,5})\.(?:gguf|safetensors)$`)

// kronkIntegrityArtifact is the subset of one `artifacts[]` entry we read.
// Size / verified_at / reason are deliberately not decoded: the size adds
// nothing over a content digest, and the timestamp and reason are operator
// diagnostics that would only travel as far as a log line.
type kronkIntegrityArtifact struct {
	Role     string `json:"role"`
	Filename string `json:"filename"`
	Digest   string `json:"digest"`
	Status   string `json:"status"`
	Verified bool   `json:"verified"`
}

// kronkIntegrityModel is one `data[]` entry. The model-level status/verified
// pair is deliberately NOT decoded: it aggregates every artifact, so a stale
// mmproj would suppress a perfectly good weights digest. The per-artifact
// verdict is the precise one.
// OwnedBy is decoded solely to rebuild the canonical id shape — see
// parseKronkIntegrity. It is NOT part of any digest or identity comparison.
type kronkIntegrityModel struct {
	ID        string                   `json:"id"`
	OwnedBy   string                   `json:"owned_by"`
	Artifacts []kronkIntegrityArtifact `json:"artifacts"`
}

// parseKronkIntegrity reduces the integrity list to one entry per model id,
// then aliases each entry onto the other id shapes it could be asked for.
//
// Models with no weights-role artifact are omitted entirely (the caller reads
// absence as "no signal" and falls back to config) rather than emitted as an
// empty record, so "Kronk didn't mention this model" and "Kronk says this model
// is unverifiable" stay distinguishable.
//
// The aliasing exists because THIS endpoint does not canonicalize its ids the
// way /kronk/models does. Kronk's `id` here is the raw models-index key, and
// its shape depends on when the operator's index was built: modern indexes are
// provider-qualified, but a legacy one holds a bare stem, and Kronk's own
// lookup still accepts both ("TODO: Remove the bare model key after
// 2026-09-18"). The /kronk/models handler papers over that by rebuilding
// `owned_by + "/" + id`; the integrity handler passes `id` straight through.
//
// The consumer (Server.ComputeWeightsDigests) looks up by the id the OPERATOR
// configured, which on any Kronk that rejects bare ids is the canonical form.
// So against a legacy index every lookup missed and the runtime_attested tier
// silently never fired — degrading to exactly the pre-feature state, which is
// why nothing failed. Same class as the catalog-lookup miss kronkCatalogKeys
// already exists to solve, so reuse it rather than hand-rolling a second
// id-shape rule that can drift from the first.
//
// Ambiguity resolves to SILENCE, matching kronkCatalog.byStem: an alias two
// different models both claim is dropped rather than awarded to whichever the
// response happened to list first, because the cost of guessing wrong is
// advertising one model's weights digest under another's id. An exact id is
// never overwritten by an alias for the same reason.
func parseKronkIntegrity(raw []byte) (map[string]ModelWeightsIntegrity, error) {
	var resp struct {
		Data []kronkIntegrityModel `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	if resp.Data == nil {
		return nil, errors.New("kronk: integrity list has no data array")
	}
	out := make(map[string]ModelWeightsIntegrity, len(resp.Data))
	// Recorded alongside out so the alias pass can tell "this model reported no
	// weights artifact" from "this model was never listed" — only the entries
	// that actually produced a record may be aliased.
	owners := make(map[string]string, len(resp.Data))
	for _, m := range resp.Data {
		if m.ID == "" {
			continue
		}
		owners[m.ID] = strings.TrimSpace(m.OwnedBy)
		weights := make([]kronkIntegrityArtifact, 0, 1)
		for _, a := range m.Artifacts {
			if a.Role == kronkArtifactRoleWeights {
				weights = append(weights, a)
			}
		}
		switch len(weights) {
		case 0:
			// No weights artifact at all — say nothing.
		case 1:
			a := weights[0]
			digest := strings.ToLower(strings.TrimSpace(a.Digest))
			if !config.IsWellFormedDigest(digest) {
				// A malformed digest is not a weaker digest, it is no digest:
				// advertising it would pollute the cross-operator compare with a
				// value nothing can reproduce.
				continue
			}
			out[m.ID] = ModelWeightsIntegrity{
				Digest:         digest,
				Filename:       strings.TrimSpace(a.Filename),
				Verified:       kronkArtifactVerified(a),
				DeclaredShards: declaredShards(weights),
			}
		default:
			// A multi-part weight set — the shape of EVERY model above
			// HuggingFace's 50GB per-file cap, so this branch covers all of the
			// frontier-scale open-weight models.
			//
			// The parts are carried, not discarded. This endpoint reports one
			// artifact PER PART, each with its own content digest, and content
			// digests are precisely what does NOT diverge between installs —
			// only the filenames around them do. Reducing the whole set to
			// `Split: true` threw away usable evidence and left runtime_attested
			// structurally unable to cover a large model. Measured on an H200
			// CVM: three parts, all verified, all matching the digests
			// HuggingFace publishes for that repo.
			//
			// ALL-OR-NOTHING, and that is the safety property. A composite
			// folded from the verified subset of a set would be a digest for
			// weights nobody serves — reproducible by no peer, corroborated by
			// no registry, and worse than saying nothing.
			//
			// The two ways a part can be unusable are NOT the same verdict, and
			// collapsing them makes the node state something false. An
			// unverified part is a real report from the runtime and the model
			// stays in the map, so the server can say `runtime_unverified`. A
			// MALFORMED digest is not a weaker digest, it is no digest — the
			// same rule the single-file branch above follows by omitting the
			// model entirely, which falls back to config and reports
			// `no_local_weights`. Reporting a parse failure as "the runtime
			// won't vouch for it" sends the operator after their runtime for a
			// defect in what it sent.
			parts := make([]string, 0, len(weights))
			malformed, unverified := false, false
			for _, a := range weights {
				digest := strings.ToLower(strings.TrimSpace(a.Digest))
				switch {
				case !config.IsWellFormedDigest(digest):
					malformed = true
				case !kronkArtifactVerified(a):
					unverified = true
				default:
					parts = append(parts, digest)
				}
			}
			switch {
			case malformed:
				// Say nothing at all about this model.
				continue
			case unverified || len(parts) != len(weights):
				out[m.ID] = ModelWeightsIntegrity{Split: true}
				continue
			}
			shards := declaredShards(weights)
			// Sorted here as well as in ComputeSplitWeightsDigest: the field is
			// exported and the server corroborates each part against the source
			// repo, so a stable order keeps that pass deterministic too.
			slices.Sort(parts)
			out[m.ID] = ModelWeightsIntegrity{
				Split: true, Parts: parts, Verified: true, DeclaredShards: shards,
			}
		}
	}
	aliasKronkIntegrity(out, owners)
	return out, nil
}

// aliasKronkIntegrity adds, for every entry in out, the other id shapes that
// entry could legitimately be asked for — see parseKronkIntegrity for why the
// integrity endpoint's ids need this and /kronk/models' do not.
//
// It mutates out in place after the exact pass has completed, which is what
// makes "an exact id always wins" structural rather than dependent on the order
// Kronk happened to list its models in.
func aliasKronkIntegrity(out map[string]ModelWeightsIntegrity, owners map[string]string) {
	// Count claimants before inserting anything: an alias is only safe when
	// exactly one model derives it.
	claims := make(map[string][]string)
	for id := range out {
		for _, key := range kronkCatalogKeys(owners[id], id) {
			if key == id {
				// The exact rung. Already in out, and self-claiming would make
				// every model look contested with itself.
				continue
			}
			claims[key] = append(claims[key], id)
		}
	}
	for key, ids := range claims {
		if len(ids) != 1 {
			// Two models derive this key. Silence beats attributing one model's
			// digest to the other — see the godoc above.
			continue
		}
		if _, taken := out[key]; taken {
			// Some model's EXACT id. Never shadow it with a derived one.
			continue
		}
		out[key] = out[ids[0]]
	}
}

func (p *KronkProvider) warnNativeOnce(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.warnedNative {
		return
	}
	p.warnedNative = true
	p.log.Warn("kronk: native model list unreachable — models will carry no discovered source "+
		"and will be dropped by the model identity gate unless zs.models[<id>].source is declared. "+
		"Kronk's /v1/kronk/* management surface requires an ADMIN token under every "+
		"KRONK_AUTHORIZATION_MODE except 'open' — the token that authenticates inference is not "+
		"sufficient (401 = missing or invalid, 403 = valid but not admin)",
		slog.Any("err", err))
}

func (p *KronkProvider) warnCatalogOnce(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.warnedCatalog {
		return
	}
	p.warnedCatalog = true
	p.log.Warn("kronk: catalog unreachable — proceeding without model capabilities or revisions",
		slog.Any("err", err))
}

// kronkSource reconstructs the HuggingFace ref a Kronk model was pulled from.
// Kronk lays its models directory out as <org>/<repo>/<file>.gguf and reports
// those two segments as owned_by / model_family, so they ARE the HF repo —
// note that model_family is the repo name (typically "…-GGUF"), which is
// distinct from both the served id and the catalog's canonical id.
//
// Returns "" unless both segments are present and the result parses: a model
// dropped straight into the models root has neither, and a fabricated
// provenance pointer is strictly worse than none — it would pass the gate
// while naming a repo that does not exist.
func kronkSource(ownedBy, modelFamily, revision string) string {
	ownedBy = strings.TrimSpace(ownedBy)
	modelFamily = strings.TrimSpace(modelFamily)
	if ownedBy == "" || modelFamily == "" {
		return ""
	}
	src := provenance.RefPrefix + ownedBy + "/" + modelFamily
	if rev := strings.TrimSpace(revision); rev != "" {
		src += "@" + rev
	}
	if !provenance.IsWellFormedRef(src) {
		return ""
	}
	return src
}

// kronkCatalog indexes the catalog for lookup by served model id. The catalog
// is always keyed by the canonical "<owned_by>/<id>", but what /v1/models and
// /kronk/models report as the id changed under us: Kronk v1.31.4 canonicalized
// them, so the served id now IS the catalog key, where before it was the bare
// GGUF file stem and the org had to come from somewhere.
//
// byStem is the fallback for the bare-stem era: the native list and the catalog
// sit behind the same auth grant but are separate calls, and if only the native
// one fails then owned_by is unknown for every model and every canonical lookup
// misses — which would silently take the embedding/rerank filter offline too.
// It holds only stems that are unambiguous across orgs, so two orgs shipping
// the same GGUF file name degrade to "no catalog metadata" rather than to the
// wrong org's capability flags. On a canonical id that gap doesn't exist, since
// the served id alone is the key.
type kronkCatalog struct {
	byCanonical map[string]kronkCatalogEntry
	byStem      map[string]kronkCatalogEntry
}

func (c kronkCatalog) lookup(ownedBy, id string) (kronkCatalogEntry, bool) {
	for _, key := range kronkCatalogKeys(ownedBy, id) {
		if e, ok := c.byCanonical[key]; ok {
			return e, true
		}
	}
	// Only when the org is UNKNOWN, and only on the exact stem.
	//
	// Both halves of that are load-bearing, and the first is easy to lose: every
	// canonical rung above is org-qualified, so reaching this line with a KNOWN
	// org means the catalog has no entry for this model under the org the runner
	// reported. byStem is keyed by stem alone, so consulting it there hands one
	// org's capability flags, revision, and embedding/rerank verdict to another
	// org's weights — and the revision then flows into kronkSource to mint
	// "hf:<this org>/<repo>@<that org's revision>". Silence is the right answer:
	// a known org that the catalog disagrees with is a two-endpoint
	// inconsistency, not a lookup to be salvaged.
	if ownedBy != "" {
		return kronkCatalogEntry{}, false
	}
	e, ok := c.byStem[id]
	return e, ok
}

// kronkCatalogKeys returns the canonical catalog keys a served model id could
// mean, most exact first. Both Kronk id eras have to work from one code path:
// an operator upgrading past v1.31.4 does so on their own schedule, and a
// version-sniffing branch would need a version the wire doesn't carry.
//
// Every rung is safe on its own terms, which is what makes trying several keys
// safe rather than a guess — and note it does NOT rest on the catalog's keys
// having any particular shape, because that shape is Kronk's to change and it
// already changed once here. The exact rung is the served id itself, so a hit is
// this model's own entry by identity. The two org-qualified rungs can only match
// the org the runner reported. The one rung that could match something unrelated
// — an unqualified trimmed base — is guarded to fire only when the base is still
// org-qualified.
//
// The profile rungs cover a model_config variant ("<base>/AGENT"), which has no
// catalog entry of its own today: it reuses the files installed for its base
// model, so the base's capability flags and revision describe it exactly.
// Without them a profile is indistinguishable from a model the catalog has never
// heard of, which costs it tool-use, reasoning, image modality, and — the one
// that matters — the embedding/rerank drop.
//
// "Most exact first" is therefore a claim about a future Kronk, not about today:
// no two rungs can hit at once while profiles are absent from the catalog, so
// every order agrees. The day Kronk publishes an entry for a profile, exact-first
// returns the profile's own flags and any other order returns the base's — so
// keep the ordering, and don't let a refactor that "can't change behavior"
// (a map, a dedup, a cheap byStem pre-check) quietly reverse it.
// TestKronkProvider_DiscoveredModels_ProfileEntryBeatsItsBase pins the profile
// case and ..._ExactIDBeatsAStemCollision pins the byStem one.
func kronkCatalogKeys(ownedBy, id string) []string {
	keys := make([]string, 0, 4)
	add := func(key string) {
		if key != "" {
			keys = append(keys, key)
		}
	}

	// Kronk >= v1.31.4: the served id is the canonical key.
	add(id)
	// Kronk <= v1.31.3: the served id was the bare stem.
	if ownedBy != "" {
		add(ownedBy + "/" + id)
	}
	if base := trimProfileSuffix(id); base != "" {
		// Unqualified only when the base is itself org-qualified, i.e. the id had
		// three segments and really is a canonical profile. Trimming a
		// two-segment id leaves a bare ORG, and a catalog that ever published a
		// slashless entry would let that org name match an unrelated model. This
		// guard is why nothing here depends on an upstream key-shape convention.
		if strings.Contains(base, "/") {
			add(base)
		}
		// Org-qualified, so safe unconditionally — this is the rung a
		// pre-v1.31.4 profile id ("<stem>/<PROFILE>") resolves through.
		if ownedBy != "" {
			add(ownedBy + "/" + base)
		}
	}
	return keys
}

// trimProfileSuffix drops a model id's final "/"-delimited segment, returning ""
// when there is nothing left to key a catalog lookup by — no slash at all, or a
// leading one (which Kronk emits for a GGUF dropped in the models root, where
// the org prefix is empty).
//
// Returning "" rather than a second boolean is the whole contract: the caller's
// only use for the result is as a map key, and an empty key is never a catalog
// key, so the two cases have the same answer and a flag distinguishing them
// would be prose no test could hold.
func trimProfileSuffix(id string) string {
	i := strings.LastIndex(id, "/")
	if i <= 0 {
		return ""
	}
	return id[:i]
}

// kronkInputModalities derives the input modalities from the catalog's
// capability flags AND whether this host actually has the model's multimodal
// projector on disk.
//
// Both halves are required, because they answer different questions. The
// catalog describes the upstream REPO ("an mmproj is published for this
// model"), while has_projection describes THIS INSTALL ("the mmproj was
// downloaded here"). A model with the first and not the second — an
// interrupted or projector-less pull — does not reject an image: llama.cpp
// silently drops it and answers from the text alone. Verified against a live
// Kronk: LFM2.5-VL with has_projection=false returned "White" for a solid blue
// image, HTTP 200. Advertising vision on that model would route paid image
// requests to a node that bills for them and ignores the picture, which is
// worse than not advertising it at all.
func kronkInputModalities(caps kronkCapabilities, hasEntry, hasProjection bool) []string {
	if !hasEntry || !hasProjection {
		return []string{"text"}
	}
	mods := []string{"text"}
	if caps.Images {
		mods = append(mods, "image")
	}
	if caps.Audio {
		mods = append(mods, "audio")
	}
	if caps.Video {
		mods = append(mods, "video")
	}
	return mods
}

// kronkNativeModel is the subset of `/v1/kronk/models data[]` we consume.
// owned_by and model_family are the models-directory path segments, i.e. the
// HuggingFace org and repo.
type kronkNativeModel struct {
	ID          string `json:"id"`
	OwnedBy     string `json:"owned_by"`
	ModelFamily string `json:"model_family"`
	// HasProjection reports whether the multimodal projector (mmproj) is
	// actually present on THIS host, which the catalog's capability flags do
	// not — see kronkInputModalities.
	HasProjection bool `json:"has_projection"`
}

// kronkCapabilities mirrors the catalog's capability block.
type kronkCapabilities struct {
	Images    bool `json:"images"`
	Audio     bool `json:"audio"`
	Video     bool `json:"video"`
	Reasoning bool `json:"reasoning"`
	Tooling   bool `json:"tooling"`
	Embedding bool `json:"embedding"`
	Rerank    bool `json:"rerank"`
}

// kronkCatalogEntry is the subset of a `/v1/kronk/catalog` summary we consume.
// ParameterCount is present only on the catalog DETAIL payload, which costs a
// GGUF head read (and possibly HuggingFace egress) per model, so it stays zero
// here; it is decoded anyway in case a future Kronk promotes it to the list.
type kronkCatalogEntry struct {
	ID             string            `json:"id"`
	OwnedBy        string            `json:"owned_by"`
	Revision       string            `json:"revision"`
	ParameterCount int64             `json:"parameter_count"`
	Capabilities   kronkCapabilities `json:"capabilities"`
}

// stem strips the org prefix off the canonical id, leaving the id a Kronk up to
// v1.31.3 reports on /v1/models. It is what keys byStem, so it serves only that
// era — see kronkCatalog.
//
// The entry's own owned_by is preferred because it is exact. The fallback cuts
// at the FIRST slash, which is the same answer whenever owned_by leads the id:
// the canonical shape is "<org>/<file stem>", so cutting there strips exactly
// the org and leaves a profile/extension id's own slash intact
// ("unsloth/Qwen3-8B-Q8_0/FMC" → "Qwen3-8B-Q8_0/FMC"). Without it, a catalog
// that omits owned_by from its list entries would key byStem by the full
// canonical id — silently making the whole stem fallback a no-op, and with it
// the embedding/rerank filter, at exactly the moment it is needed.
func (e kronkCatalogEntry) stem() string {
	if e.OwnedBy != "" {
		return strings.TrimPrefix(e.ID, e.OwnedBy+"/")
	}
	if _, rest, ok := strings.Cut(e.ID, "/"); ok {
		return rest
	}
	return e.ID
}

func parseKronkModelIDs(raw []byte) ([]string, error) {
	var resp struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	if resp.Data == nil {
		return nil, errors.New("kronk: models list has no data array")
	}
	ids := make([]string, 0, len(resp.Data))
	for _, m := range resp.Data {
		if m.ID != "" {
			ids = append(ids, m.ID)
		}
	}
	return ids, nil
}

func parseKronkNativeModels(raw []byte) (map[string]kronkNativeModel, error) {
	var resp struct {
		Data []kronkNativeModel `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	if resp.Data == nil {
		return nil, errors.New("kronk: native models list has no data array")
	}
	out := make(map[string]kronkNativeModel, len(resp.Data))
	for _, m := range resp.Data {
		if m.ID != "" {
			out[m.ID] = m
		}
	}
	return out, nil
}

// parseKronkCatalog decodes the catalog, which is a bare JSON array rather
// than a {"data": []} envelope.
func parseKronkCatalog(raw []byte) (kronkCatalog, error) {
	var entries []kronkCatalogEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return kronkCatalog{}, err
	}
	c := kronkCatalog{
		byCanonical: make(map[string]kronkCatalogEntry, len(entries)),
		byStem:      make(map[string]kronkCatalogEntry, len(entries)),
	}
	ambiguous := make(map[string]struct{})
	for _, e := range entries {
		if e.ID == "" {
			continue
		}
		c.byCanonical[e.ID] = e
		stem := e.stem()
		if _, dup := c.byStem[stem]; dup {
			// Two orgs, same file name: drop the stem rather than pick one.
			ambiguous[stem] = struct{}{}
			continue
		}
		c.byStem[stem] = e
	}
	for stem := range ambiguous {
		delete(c.byStem, stem)
	}
	return c, nil
}
