/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
	"github.com/TxnLab/zs-node/internal/provenance"
)

// configPlan is the resolved answer to "what should this node's config.yaml
// say". It is deliberately a flat, template-shaped struct rather than a
// config.Config: rendering a config.Config with yaml.Marshal would emit every
// defaulted field and carry no comments, producing a file no operator wants
// to read or edit. The plan holds only what the wizard actually decided.
type configPlan struct {
	// Provenance of the file itself, for the header comment.
	Runtime        string
	RuntimeVersion string
	ProbeMode      string
	GeneratedAt    string

	// server
	Listen        string
	PrivateListen string
	// SSEKeepalive is emitted ONLY when non-empty — set from a --from config
	// whose value differs from the built-in default, so a fresh config stays
	// clean (convention over configuration) while an operator's customization
	// survives a re-run.
	SSEKeepalive string
	LogLevel     string
	LogFormat    string

	// algod
	Network string

	// chain. Solana selects the Solana rail, whose cluster preset
	// (SolanaNetwork) stands where algod.network and zs.escrow_app_id do on
	// Algorand. The rest of the chain block is never asked: a --from config's
	// is carried so a re-run stays on the cluster, and under the policy, it
	// was on.
	Solana          bool
	SolanaNetwork   string
	SolanaRPCURL    string
	SolanaWSURL     string
	SolanaProgramID string
	SolanaSettings  []planChainSetting
	// SolanaRail is a --from config's rails.solana, never asked and carried
	// whole: a re-run that dropped it would take the node off its second
	// rail without a word.
	SolanaRail *config.SolanaRailConfig
	// TEEBlock is a --from config's top-level `tee:` mapping as its file
	// writes it. The wizard never asks about confidential mode, and a re-run
	// that dropped the block would bring the node back without it, with no
	// error anywhere.
	TEEBlock []byte
	// Drain is the server drain timings; nil writes none, leaving the
	// node's defaults. Set for a dstack deployment, whose CVM stop deadline
	// the defaults overrun.
	Drain *planDrain
	// teeUpstream is what --tee learned about the backend during the
	// interrogation, for applyTEE.
	teeUpstream *teeUpstream

	// llm
	Provider                 string
	BaseURL                  string
	APIKeyEnv                string
	TranslateResponsesToChat bool
	HasLLM                   bool

	// zs
	OperatorID       uint64
	NodeID           uint64
	EscrowAppID      uint64
	EscrowAppDefault bool // true when the app id comes from the network preset
	// OnChainBaseURL is this node's registered baseUrl, carried from the chain
	// preflight so the listen-port reconcile can run after askServing fixes the
	// port. Not rendered — it only feeds the port-mismatch note.
	OnChainBaseURL   string
	MaxActiveTickets int
	// MaxActiveTicketsWhy explains a non-default concurrency cap in the
	// generated comment (e.g. "matches llama-server's total_slots"). Cleared
	// the moment the operator answers the prompt with a different number, so
	// the file never attributes their answer to the backend.
	MaxActiveTicketsWhy string
	// CapacityCeiling is the smallest admission capacity the backend reported
	// for a model that INHERITS the global cap — i.e. the number above which
	// raising zs.max_active_tickets starts buying refusals for a model we have
	// evidence about. 0 = no signal. Not rendered; it only arms askServing's
	// warning, the way OnChainBaseURL only feeds the port-mismatch note.
	CapacityCeiling int
	// SigningKeyLoaded is set when the chain check found the node's signing key
	// in this shell's environment. Not rendered; it only changes the closing
	// "Next:" hint from "set the key" to "keep it set".
	SigningKeyLoaded     bool
	SettlementDBPath     string
	SettlementLapseGrace int
	BuiltinTools         bool
	RelayOnly            bool

	// image_llm (openai_passthrough) — set when >=1 discovered image model is
	// selected. ImageBaseURL is the upstream OpenAI-compatible image API root;
	// the API key rides the env (ImageAPIKeyEnv), never the YAML.
	HasImageLLM    bool
	ImageBaseURL   string
	ImageAPIKeyEnv string

	DefaultPricing *planPricing
	Models         []planModel

	// Notes are rendered into the file header: the wizard's own findings, so
	// the operator can see why a value was chosen without re-running.
	Notes []string
}

// planPricing is a USD-per-1M rate triple. CacheRead is a pointer because
// omitting it (bill cached reads at the input rate) differs from setting 0
// (cached reads free) — the same nil-vs-zero distinction config.ModelPricing
// makes.
type planPricing struct {
	Input     float64
	Output    float64
	CacheRead *float64
	// LongContext is the long-context (surcharge) tier, when the model declares
	// one (xAI/Grok's context cliff). nil = flat pricing.
	LongContext *planLongContext
}

// planLongContext is the high (long-context) tier for a planPricing: the
// prompt-token threshold plus the high rate set. Same nil-vs-zero CacheRead rule
// as planPricing.
type planLongContext struct {
	ThresholdTokens uint64
	Input           float64
	Output          float64
	CacheRead       *float64
}

// planModel is one entry under zs.models.
type planModel struct {
	ID string
	// Source is emitted only when the node would NOT derive it from the id.
	Source string
	// Pricing nil means "inherit zs.default_pricing" (rendered as `pricing: {}`).
	Pricing *planPricing
	Context *planContext
	// Image, when set, makes this a dedicated image-generation model (an
	// image: block) served via the openai_passthrough image backend, rather
	// than a chat model. Mutually exclusive with Pricing/Context in practice —
	// the template renders one or the other.
	Image *planImage
	// ImageTools, when set on a CHAT model, offers the built-in image
	// generation/edit tools that dispatch into a configured image model.
	ImageTools *planImageTools
	// Why annotates the entry with where its capability values came from.
	Why string
	// SizingWhy annotates max_output_tokens specifically. It is separate from
	// Why because the Sizing step runs AFTER modelFromReport computed Why, and
	// because the value may have come from the operator's own keystrokes or from
	// the wizard's suggestion — neither of which is a discovery layer Why can
	// name.
	SizingWhy string
	// MaxActiveTickets overrides zs.max_active_tickets for this model; 0 =
	// inherit the global. A sibling of `context:`, not a member of it, which is
	// why it lives here rather than on planContext. MaxActiveTicketsWhy
	// annotates it, the way SizingWhy annotates max_output_tokens.
	MaxActiveTickets    int
	MaxActiveTicketsWhy string
}

// planImageTools is a chat model's zs.models[].image_tools block: the built-in
// image generation / edit tools it offers, each bound to a configured image
// model.
type planImageTools struct {
	Generation *planImageTool
	Edit       *planImageTool
}

// planImageTool is one image tool's binding: the image model it dispatches into
// and the per-image rate it bills (required > 0 — there are no free image
// tools).
type planImageTool struct {
	Model string
	Rate  float64
}

// RateStr is exported for the YAML template.
func (t *planImageTool) RateStr() string { return trimFloat(t.Rate) }

// planImage is the zs.models[].image block for the openai_passthrough image
// backend: a per-image USD generation rate and/or an edit rate. Both are
// pointers so "route not served" (nil) is distinct from "free" (0) — the same
// nil-vs-zero discipline config.ImageConfig keeps — which lets an edit-only
// model round-trip through --from without gaining a spurious generation route.
// No workflow templates or sampler defaults, unlike the ComfyUI backends.
type planImage struct {
	Rate     *float64
	EditRate *float64
	MaxN     int
}

// The image accessors are exported because the YAML template calls them.
func (i *planImage) HasRate() bool { return i != nil && i.Rate != nil }
func (i *planImage) ImageRate() string {
	if i == nil || i.Rate == nil {
		return ""
	}
	return trimFloat(*i.Rate)
}
func (i *planImage) HasEditRate() bool { return i != nil && i.EditRate != nil }
func (i *planImage) ImageEditRate() string {
	if i == nil || i.EditRate == nil {
		return ""
	}
	return trimFloat(*i.EditRate)
}
func (i *planImage) HasMaxN() bool { return i != nil && i.MaxN > 0 }

// planContext is the zs.models[].context block.
type planContext struct {
	ContextWindow    uint64
	MaxOutputTokens  uint64
	InputModalities  []string
	OutputModalities []string
	ToolUse          *bool
	Reasoning        *planReasoning
	MaxInputImages   uint64
}

// contextReasoning is the reasoning block this entry carries, or nil. Both
// accessors exist because modelFromReport omits Context entirely for a model
// whose every capability came back unknown — and an operator's declared
// reasoning block still has to land on such a model.
func (m *planModel) contextReasoning() *planReasoning {
	if m.Context == nil {
		return nil
	}
	return m.Context.Reasoning
}

func (m *planModel) setContextReasoning(r *planReasoning) {
	if r == nil {
		return
	}
	if m.Context == nil {
		m.Context = &planContext{}
	}
	m.Context.Reasoning = r
}

// empty reports whether the block would render nothing, so the template can
// omit it entirely rather than emitting `context:` with no children.
func (c *planContext) empty() bool {
	if c == nil {
		return true
	}
	return c.ContextWindow == 0 && c.MaxOutputTokens == 0 &&
		len(c.InputModalities) == 0 && len(c.OutputModalities) == 0 &&
		c.ToolUse == nil && c.Reasoning == nil && c.MaxInputImages == 0
}

type planReasoning struct {
	Supported      bool
	AllowedEfforts []string
	DefaultEffort  string
}

// YAMLList renders a string slice as a YAML flow sequence.
func yamlList(in []string) string {
	if len(in) == 0 {
		return "[]"
	}
	quoted := make([]string, len(in))
	for i, v := range in {
		quoted[i] = strconv.Quote(v)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// yamlKey renders a model id as a mapping key. Ids carrying "/" , ":" or "."
// are legal YAML keys unquoted, but quoting every id is unambiguous and
// matches how operators write them.
func yamlKey(id string) string { return strconv.Quote(id) }

// The rate accessors are exported because the YAML template calls them.
// Trailing zeros are trimmed so a value pasted from a vendor price page
// round-trips looking the way it was typed.
func (p *planPricing) InputRate() string  { return trimFloat(p.Input) }
func (p *planPricing) OutputRate() string { return trimFloat(p.Output) }
func (p *planPricing) CacheReadRate() string {
	if p == nil || p.CacheRead == nil {
		return ""
	}
	return trimFloat(*p.CacheRead)
}
func (p *planPricing) HasCacheRead() bool { return p != nil && p.CacheRead != nil }

// Long-context (surcharge) tier accessors — exported because the YAML template
// calls them. HasLongContext gates the whole `long_context:` block.
func (p *planPricing) HasLongContext() bool { return p != nil && p.LongContext != nil }
func (p *planPricing) LongContextThreshold() uint64 {
	if p == nil || p.LongContext == nil {
		return 0
	}
	return p.LongContext.ThresholdTokens
}
func (p *planPricing) LongContextInputRate() string {
	if p == nil || p.LongContext == nil {
		return ""
	}
	return trimFloat(p.LongContext.Input)
}
func (p *planPricing) LongContextOutputRate() string {
	if p == nil || p.LongContext == nil {
		return ""
	}
	return trimFloat(p.LongContext.Output)
}
func (p *planPricing) HasLongContextCacheRead() bool {
	return p != nil && p.LongContext != nil && p.LongContext.CacheRead != nil
}
func (p *planPricing) LongContextCacheReadRate() string {
	if !p.HasLongContextCacheRead() {
		return ""
	}
	return trimFloat(*p.LongContext.CacheRead)
}

// Free reports an explicitly-free model (both rates zero), which the node
// treats as deliberate and never inherits the default for.
func (p *planPricing) Free() bool { return p != nil && p.Input == 0 && p.Output == 0 }

// modelFromReport projects a probe result onto a plan entry, carrying only the
// fields the node's config actually understands.
//
// The `source` field is emitted only when the node would not otherwise derive
// it: an id that is already an "org/model" pair gets a source auto-derived at
// load (config.inferModelSources), and a frontier-whitelisted id either needs
// none (closed weights — the whitelist is its identity) or has its public HF
// repo derived at load too (config.applyFrontierHFSources). Emitting a
// redundant one would just be noise — see derivedSourceFor.
func modelFromReport(m probe.Model) planModel {
	pm := planModel{ID: m.ID}
	if m.Provenance == probe.ProvenanceSource && m.Source != "" {
		pm.Source = m.Source
	}
	ctx := &planContext{
		ContextWindow:    m.ContextWindow,
		MaxOutputTokens:  m.MaxOutputTokens,
		InputModalities:  m.InputModalities,
		OutputModalities: m.OutputModalities,
		ToolUse:          m.ToolUse,
		MaxInputImages:   m.MaxInputImages,
	}
	if m.Reasoning != nil {
		ctx.Reasoning = &planReasoning{
			Supported:      m.Reasoning.Supported,
			AllowedEfforts: m.Reasoning.AllowedEfforts,
			DefaultEffort:  m.Reasoning.DefaultEffort,
		}
	}
	if !ctx.empty() {
		pm.Context = ctx
	}
	pm.Why = describeOrigins(m)
	return pm
}

// describeOrigins summarizes which layer supplied each capability, so the
// generated YAML can carry a one-line "# discovered by: ..." breadcrumb.
func describeOrigins(m probe.Model) string {
	seen := map[probe.Origin]bool{}
	var order []probe.Origin
	for _, field := range []string{"context_window", "max_output_tokens", "input_modalities", "tool_use", "reasoning"} {
		o := probe.Origin("")
		if m.Origins != nil {
			o = m.Origins[field]
		}
		if o == "" || seen[o] {
			continue
		}
		seen[o] = true
		order = append(order, o)
	}
	if len(order) == 0 {
		return ""
	}
	parts := make([]string, len(order))
	for i, o := range order {
		parts[i] = string(o)
		// Name the catalog provider whose card was read. A popular model is
		// listed by its first-party vendor and by many resellers at different
		// prices, so "models.dev" alone doesn't say whose rates these are —
		// which is exactly what makes a wrong one hard to spot in review.
		if o == probe.OriginCatalog {
			if provider, _, ok := strings.Cut(m.CatalogID, "/"); ok && provider != "" {
				parts[i] += " (" + provider + ")"
			}
		}
	}
	return strings.Join(parts, ", ")
}

// applyMargin grosses an upstream list rate up by a percentage margin. The
// node's published rates are what the OPERATOR receives; the protocol fee is
// added on top and paid by the payer, so a passthrough operator only needs to
// cover their own upstream bill plus whatever margin they want.
//
// Rates are rounded to 4 decimal places: microUSDC has 6 decimals per token
// *million*, so 4 places is well inside the representable range and keeps the
// YAML readable.
func applyMargin(cost *probe.Pricing, marginPct float64) *planPricing {
	if cost == nil {
		return nil
	}
	f := 1 + marginPct/100
	out := &planPricing{
		Input:  round4(cost.Input * f),
		Output: round4(cost.Output * f),
	}
	// A cache-read rate is only worth declaring when it is actually a
	// discount. Omitting the field means "bill cached reads at input_rate",
	// which is precisely what a cache_read_rate equal to (or above) the input
	// rate would do — so emitting it would be noise that reads like a
	// deliberate choice.
	if cost.CacheRead != nil {
		cr := round4(*cost.CacheRead * f)
		if cr < out.Input {
			out.CacheRead = &cr
		}
	}
	// Long-context (surcharge) tier: gross the high rates up by the SAME margin so
	// a >threshold request covers the operator's higher upstream bill plus margin.
	// The node validates high >= base; one factor `f` scales both, so the ordering
	// the catalog already satisfies is preserved. The high cache-read follows the
	// base rule — emitted only when it is a genuine discount below the HIGH input.
	if cost.LongContext != nil && cost.LongContext.ThresholdTokens > 0 {
		lc := &planLongContext{
			ThresholdTokens: cost.LongContext.ThresholdTokens,
			Input:           round4(cost.LongContext.Input * f),
			Output:          round4(cost.LongContext.Output * f),
		}
		if cost.LongContext.CacheRead != nil {
			cr := round4(*cost.LongContext.CacheRead * f)
			if cr < lc.Input {
				lc.CacheRead = &cr
			}
		}
		out.LongContext = lc
	}
	return out
}

func round4(v float64) float64 { return math.Round(v*10000) / 10000 }

// suspectLongContextCacheDiscount reports whether the catalog's long-context
// tier claims a WORSE cached-read discount than its base tier does. Cached
// reads normally scale with the surcharge — a provider that doubles input and
// output above the threshold doubles the cached rate with them — so the inverse
// is the signature of a stale hand-curated tier upstream rather than a
// deliberate price. It is advisory only: the catalog is the weakest origin
// layer and an operator's own declared rate always wins, so this drives a note,
// never a rejection.
func suspectLongContextCacheDiscount(cost *probe.Pricing) bool {
	if cost == nil || cost.CacheRead == nil || cost.Input <= 0 {
		return false
	}
	lc := cost.LongContext
	if lc == nil || lc.CacheRead == nil || lc.Input <= 0 {
		return false
	}
	// Compare discount ratios, not rates: the surcharge scales everything, so
	// only the ratio says whether cached reads got relatively more expensive
	// above the threshold. The epsilon keeps an exactly-proportional tier (the
	// correct shape) from tripping on float division noise.
	const eps = 1e-9
	return *lc.CacheRead/lc.Input > *cost.CacheRead/cost.Input+eps
}

// applyImageMargin grosses an upstream per-image list cost up by a percentage
// margin — the image analog of applyMargin (which works on token-rate triples).
// The result is a per-image USD rate for the zs.models[].image block.
func applyImageMargin(costUSD, marginPct float64) float64 {
	return round4(costUSD * (1 + marginPct/100))
}

// existingImage pulls an operator's declared per-model image rates out of a
// loaded config so --from preserves them rather than re-deriving from
// image_price. Returns nil when the model has no image: block.
func existingImage(cfg *config.Config, id string) *planImage {
	if cfg == nil {
		return nil
	}
	mc, ok := cfg.Zs.Models[id]
	if !ok || mc.Image == nil {
		return nil
	}
	img := &planImage{MaxN: mc.Image.MaxN}
	if mc.Image.Rate != nil {
		r := *mc.Image.Rate
		img.Rate = &r
	}
	if mc.Image.EditRate != nil {
		er := *mc.Image.EditRate
		img.EditRate = &er
	}
	return img
}

// derivedSourceFor returns the source config.Load auto-derives for an id, or ""
// when the id has none. Mirrors BOTH derivations, and must keep mirroring any
// future one (see existingSources for why):
//   - config.inferModelSources — the id is already an "org/model" pair;
//   - config.applyFrontierHFSources — the id is frontier-whitelisted AND its
//     weights are public on HuggingFace (provenance.FrontierRepo).
func derivedSourceFor(id string) string {
	if repo, ok := provenance.FrontierRepo(id); ok {
		return provenance.RefPrefix + repo
	}
	org, model, ok := strings.Cut(strings.TrimSpace(id), "/")
	if !ok || org == "" || model == "" || strings.Contains(model, "/") {
		return ""
	}
	return "hf:" + id
}

// existingSources extracts the operator's already-declared model sources from
// a loaded config, so --from keeps them and the provenance step doesn't
// re-derive (or contradict) a deliberate choice.
//
// Sources matching one config.Load derives on its own (derivedSourceFor) are
// skipped. config.Load WRITES those inferences into the struct, so a config the
// wizard generated without a `source:` line comes back from --from carrying one
// — and re-emitting it would make every re-run add a redundant field, breaking
// idempotence. Worse, it would freeze a value the node owns: an explicit source
// always wins, so a later correction to the curated HF repo map (or to the
// inference rule) would never reach a config the wizard had already pinned.
// Skipping is semantically free: the node derives the identical value at load.
func existingSources(cfg *config.Config) map[string]string {
	if cfg == nil {
		return nil
	}
	out := map[string]string{}
	for id, mc := range cfg.Zs.Models {
		if mc.Source == derivedSourceFor(id) {
			continue
		}
		if mc.Source != "" {
			out[id] = mc.Source
		}
	}
	return out
}

// existingReasoning pulls an operator's declared reasoning block out of a
// loaded config so --from preserves it rather than replacing it with the fresh
// probe result. Returns nil when the model declares none.
func existingReasoning(cfg *config.Config, id string) *planReasoning {
	if cfg == nil {
		return nil
	}
	mc, ok := cfg.Zs.Models[id]
	if !ok || mc.Context == nil || mc.Context.Reasoning == nil {
		return nil
	}
	r := mc.Context.Reasoning
	return &planReasoning{
		Supported:      r.Supported,
		AllowedEfforts: append([]string(nil), r.AllowedEfforts...),
		DefaultEffort:  r.DefaultEffort,
	}
}

// mergeReasoning folds an operator's declared reasoning block over the probe's
// so a --from re-run doesn't silently discard it. Nothing else in the wizard
// wrote reasoning back, so a hand-trimmed allowed_efforts (or a deliberate
// supported: false) was lost on every re-run — while the node itself resolves
// the same conflict the other way, config replacing discovery wholesale.
//
// Preserving is per FIELD, and an empty one is "no preference expressed": an
// operator who declared only supported: false still gets the probe's effort
// list rather than none.
//
// One tier is NOT preserved: one the backend ANSWERED with a structured 4xx.
// Keeping that is a guaranteed 400 for any client that selects it —
// responsestochat forwards reasoning.effort as reasoning_effort — and it is the
// case doctor reports as a hard failure. A tier the backend never answered (the
// card didn't name it, or the ladder broke before reaching it) is a different
// thing entirely and survives, because nothing observed a rejection; doctor only
// warns about those. The two commands agree by construction: what doctor FAILS
// on, the wizard drops; what doctor WARNS about, the wizard keeps.
//
// The drop applies even when the probe reached no OVERALL verdict, which is why
// refusals are carried per tier rather than derived from what the probe claimed.
// A refusal is its own answer; a ladder that fell over three tiers later does
// not make it un-happen, and skipping the filter there would hand the operator
// back a tier the backend had already said no to.
//
// Returns the merged block and a note for the generated config when the result
// differs from what the probe established — "not silently" is the whole point,
// and the operator is the one who has to decide which is right.
func mergeReasoning(probed, declared *planReasoning, refusedTiers []string) (*planReasoning, string) {
	if declared == nil {
		return probed, ""
	}
	refused := setOf(refusedTiers)
	kept, dropped := dropRefused(declared.AllowedEfforts, refused)

	if probed == nil {
		// The probe reached no verdict (an inconclusive ladder with no baseline,
		// or no signal at all), so the operator's block is the only claim there
		// is — minus anything individually refused above.
		out := &planReasoning{
			Supported:      declared.Supported,
			AllowedEfforts: kept,
			DefaultEffort:  mergeDefaultEffort(declared.DefaultEffort, "", kept, refused),
		}
		return out, reasoningNote(nil, out, dropped)
	}

	if len(kept) == 0 {
		kept = probed.AllowedEfforts
	}
	out := &planReasoning{
		Supported:      declared.Supported,
		AllowedEfforts: kept,
		DefaultEffort:  mergeDefaultEffort(declared.DefaultEffort, probed.DefaultEffort, kept, refused),
	}
	return out, reasoningNote(probed, out, dropped)
}

// dropRefused splits a declared effort list into the tiers that survive and the
// tiers the backend answered no to.
func dropRefused(declared []string, refused map[string]bool) (kept, dropped []string) {
	for _, e := range declared {
		if refused[e] {
			dropped = append(dropped, e)
			continue
		}
		kept = append(kept, e)
	}
	return kept, dropped
}

// mergeDefaultEffort keeps the operator's default_effort unless it is one the
// backend refused, or one the merged list can no longer honor — either would
// advertise a setting the node then rejects. An EMPTY list is not a
// contradiction: it means no efforts are advertised at all, not that none work,
// so a declared default still stands against it.
func mergeDefaultEffort(declared, probed string, kept []string, refused map[string]bool) string {
	if declared == "" || refused[declared] {
		return probed
	}
	if len(kept) == 0 || setOf(kept)[declared] {
		return declared
	}
	return probed
}

// reasoningNote describes what the merge kept over the probe's own finding, or
// "" when the two agree. A nil probed means the probe reached no verdict, so
// there is nothing to have diverged FROM — only a drop is worth reporting.
func reasoningNote(probed, merged *planReasoning, refused []string) string {
	var parts []string
	if probed != nil {
		if merged.Supported != probed.Supported {
			parts = append(parts, fmt.Sprintf("kept your reasoning.supported: %t (this backend %s)",
				merged.Supported, emitsOrNot(probed.Supported)))
		}
		if !equalStrings(merged.AllowedEfforts, probed.AllowedEfforts) {
			parts = append(parts, fmt.Sprintf("kept your allowed_efforts [%s] (the probe established %s)",
				strings.Join(merged.AllowedEfforts, " "), describeEfforts(probed.AllowedEfforts)))
		}
	}
	if len(refused) > 0 {
		parts = append(parts, fmt.Sprintf("dropped %s — the backend rejected %s outright, so a client selecting one gets a 400",
			strings.Join(refused, ", "), pluralTier(len(refused))))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ") + ". Delete the reasoning block and re-run to adopt what the probe found."
}

// describeEfforts renders an effort list for the note, spelling out the empty
// case rather than printing a bare "[]" into a file an operator has to act on.
func describeEfforts(efforts []string) string {
	if len(efforts) == 0 {
		return "none this backend would accept"
	}
	return "[" + strings.Join(efforts, " ") + "]"
}

// sameReasoning reports whether two blocks would render identically.
func sameReasoning(a, b *planReasoning) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Supported == b.Supported && a.DefaultEffort == b.DefaultEffort &&
		equalStrings(a.AllowedEfforts, b.AllowedEfforts)
}

// withConfigOrigin adds the config layer to a capability breadcrumb, so the
// generated "# capabilities from:" line names it when a declared value won.
func withConfigOrigin(why string) string {
	if why == "" {
		return string(probe.OriginConfig)
	}
	if strings.Contains(why, string(probe.OriginConfig)) {
		return why
	}
	return why + ", " + string(probe.OriginConfig)
}

func emitsOrNot(supported bool) string {
	if supported {
		return "does reason"
	}
	return "showed no sign of reasoning"
}

func pluralTier(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

func setOf(in []string) map[string]bool {
	out := make(map[string]bool, len(in))
	for _, s := range in {
		out[s] = true
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// existingPricing pulls an operator's declared per-model rates out of a
// loaded config so --from preserves them rather than re-deriving from the
// catalog. A placeholder (`pricing: {}`) returns nil — that entry inherits
// the default and should keep doing so.
func existingPricing(cfg *config.Config, id string) *planPricing {
	if cfg == nil {
		return nil
	}
	mc, ok := cfg.Zs.Models[id]
	if !ok {
		return nil
	}
	return planPricingFrom(mc.Pricing)
}

// planPricingFrom converts a config.ModelPricing into the plan's shape, or nil
// when neither primary rate is set (a placeholder that inherits the default, which
// the wizard renders as `pricing: {}`). It carries the cache-read rate and the
// long-context tier verbatim so a --from re-run preserves an operator's
// hand-written pricing rather than silently dropping it.
func planPricingFrom(mp *config.ModelPricing) *planPricing {
	if mp == nil || (mp.InputRate == nil && mp.OutputRate == nil) {
		return nil
	}
	p := &planPricing{}
	if mp.InputRate != nil {
		p.Input = *mp.InputRate
	}
	if mp.OutputRate != nil {
		p.Output = *mp.OutputRate
	}
	if mp.CacheReadRate != nil {
		cr := *mp.CacheReadRate
		p.CacheRead = &cr
	}
	if lc := mp.LongContext; lc != nil && lc.ThresholdTokens > 0 {
		pl := &planLongContext{ThresholdTokens: lc.ThresholdTokens}
		if lc.InputRate != nil {
			pl.Input = *lc.InputRate
		}
		if lc.OutputRate != nil {
			pl.Output = *lc.OutputRate
		}
		if lc.CacheReadRate != nil {
			cr := *lc.CacheReadRate
			pl.CacheRead = &cr
		}
		p.LongContext = pl
	}
	return p
}

// validatePlan catches the config-level mistakes the wizard can make before
// the file is even rendered, with messages aimed at the operator rather than
// at a YAML line number. config.Load's validator is still the authority — this
// only front-runs the two cases whose validator message is hard to act on.
func validatePlan(p *configPlan) error {
	if p.RelayOnly {
		// A Solana relay reads the program its chain block names instead.
		if !p.Solana && p.EscrowAppID == 0 {
			return fmt.Errorf("relay-only nodes still need zs.escrow_app_id (a relay proves it controls its operator's signing key)")
		}
		return nil
	}
	if !p.HasLLM {
		return fmt.Errorf("no LLM backend was configured and the node is not relay-only — it would serve nothing")
	}
	// A serving node needs at least one thing to serve: either a declared
	// model, or default_pricing (which makes every upstream-discovered model
	// reservable). The daemon's own error for this names the YAML shape
	// ("set zs.default_pricing or list at least one model"); catching it here
	// lets us say what actually happened — the backend advertised no model the
	// wizard could keep.
	if len(p.Models) == 0 && p.DefaultPricing == nil {
		return fmt.Errorf("the backend advertised no serveable model and no default price was set — load a model on the backend, name one with --models, or set a default rate. A node with an empty catalog is never selected")
	}
	// Every model must end up with a rate, either its own or an inherited
	// default. The node rejects a placeholder `pricing: {}` when
	// default_pricing is unset, and that error names the YAML shape rather
	// than the decision the operator actually got wrong.
	if p.DefaultPricing == nil {
		for _, m := range p.Models {
			// Image models price via image_rate, not token rates — they never
			// inherit default_pricing, so a nil Pricing on one is correct (the
			// real loader exempts them the same way). Only chat models need a
			// token rate here.
			if m.Image == nil && m.Pricing == nil {
				return fmt.Errorf("model %q has no pricing and there is no zs.default_pricing to inherit — set a default rate or give every model its own", m.ID)
			}
		}
	}
	// A cap at or above the window is unroutable: the reservation is
	// input + max_output, so the fit check becomes input + window <= window,
	// which no non-empty request satisfies, and the node's own reserve gate
	// refuses max_output >= context_window on top. Never emit a config in that
	// state — the node would load, advertise the model, and serve nobody.
	for _, m := range p.Models {
		if m.Context == nil || m.Context.MaxOutputTokens == 0 || m.Context.ContextWindow == 0 {
			continue
		}
		if m.Context.MaxOutputTokens >= m.Context.ContextWindow {
			return fmt.Errorf("model %q declares max_output_tokens %d against a context_window of %d — the reservation is input+output, so a cap at or above the window leaves no room for a prompt and this node would never be selected",
				m.ID, m.Context.MaxOutputTokens, m.Context.ContextWindow)
		}
	}
	return nil
}
