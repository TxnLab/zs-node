/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

// policyHashScheme is the domain/version tag prefixed before the canonical
// JSON when computing PolicyHash (mirrors the domain-tag → sha256 convention
// used for signed structures in proto/go/ticket). The "-v1" suffix lets the
// policyView shape evolve later without silently colliding with hashes minted
// under an older definition — bump it if the set of policy fields changes in a
// way consumers must not confuse with the old scheme.
//
// Weigh a bump carefully: it changes EVERY node's PolicyHash, and the scheme is
// not observable on the wire (the tag is hashed inside the digest), so
// consumers cannot tell "the scheme changed" from "the operator changed the
// rate card". Adding a field to policyView is therefore a fleet-wide event, not
// a local one.
const policyHashScheme = "zs-config-policy-v1\x00"

// PolicyHash returns a stable fingerprint of this node's operator-*policy*
// config: the deployment-independent subset advertised (directly or in spirit)
// on /v1/zs/details that governs WHAT the node serves and AT WHAT PRICE —
// the per-model rate card + capacity/capability envelope, the built-in tool
// roster, the public rate limits, the per-request minimum charge, the oracle
// source, and relay mode.
//
// It deliberately EXCLUDES everything that is deployment-, identity-, infra-,
// or secret-shaped, plus pure operational tuning, so two nodes running the
// same operator policy produce the SAME hash regardless of their listen
// address, file paths, algod endpoint, escrow app id, or per-node identity —
// and the hash flips whenever an operator changes a policy field. Excluded
// (not exhaustive, but the notable ones): operator_id /
// nfd_app_id / owner_addr / signing_addr; the entire server.*,
// algod.*, logging.*, llm.*, image_llm.*, and tee.* blocks; escrow_app_id,
// allow_private_relay_targets, builtin_tools.web_read.allow_private_targets,
// mempool_*, all settlement_*, self_eviction, nfd.api_url,
// and the oracle tuning knobs other than oracle.source.
//
// The result is "sha256:<hex>" over the canonical JSON of the policy view,
// prefixed with policyHashScheme. Values are normalized through the existing
// resolver helpers (ResolveModelPricing, MaxActiveTicketsFor, ExpiresAfterFor,
// IsEnabled, …) so that semantically-equal configs — e.g. an inherited
// `pricing: {}` vs. the default stated inline — hash equal. Informational
// only: clients MUST NOT drive routing or settlement from it.
func (c *Config) PolicyHash() string {
	view := c.Zs.policyView()

	// Retention is filled in HERE rather than in policyModelFor because it is
	// derived from llm/image_llm/tee — sections HayaiConfig cannot see — and
	// duplicating the derivation to reach it would produce exactly the drift
	// RetentionForModel exists to prevent.
	//
	// It belongs in the fingerprint even though base_url itself is excluded as
	// infra-shaped: an operator silently moving from an enforced-ZDR upstream to
	// a retaining one has changed what the node promises, which is policy. The
	// derived TIER is what is hashed, never the URL, so the hash stays portable
	// across a fleet serving the same policy from different endpoints.
	//
	// omitempty carries the upgrade, the same way policyLongContext does: a node
	// with no retention signal drops the key and canonicalizes byte-identically
	// to a pre-field binary, so there is no reason to bump policyHashScheme.
	//
	// Read that narrowly — it is NOT "no churn". A hosted passthrough with no
	// guarantee resolves to "" and does not move, but `provider: local` and every
	// loopback lmstudio / llamacpp / kronk / comfyui node resolves to
	// `no_upstream`, so that whole population's config_hash DOES change on
	// upgrade. That is tolerable only because SPEC.md marks config_hash advisory
	// — clients must not drive routing or settlement from it — and because those
	// nodes' policy descriptions genuinely gained something. Don't let the
	// sentence above be read as a promise nothing moves.
	for i := range view.Models {
		view.Models[i].Retention = c.RetentionForModel(view.Models[i].ID)
	}

	b, err := json.Marshal(view)
	if err != nil {
		// policyView holds only JSON-safe leaf types, so Marshal cannot
		// fail in practice. Degrade to hashing the scheme tag alone
		// rather than panicking on the (rate-limited, public) discovery
		// path.
		b = nil
	}
	digest := sha256.Sum256(append([]byte(policyHashScheme), b...))
	return "sha256:" + hex.EncodeToString(digest[:])
}

// policyView is the deployment-independent projection of HayaiConfig that
// PolicyHash fingerprints. It has json tags and NO maps (models is a sorted
// slice; set-like string slices are sorted) so json.Marshal is deterministic.
//
// The float64 rate fields hash deterministically because they come straight
// from config literals — encoding/json emits the shortest round-trippable
// form, which is stable across platforms for a given value. Only feed raw
// config values through here, never floats produced by arithmetic (e.g. a
// unit conversion): a computed value could differ in its low bits across
// builds and make the fingerprint non-portable across an otherwise-identical
// fleet.
type policyView struct {
	RelayOnly    bool               `json:"relay_only"`
	MaxActive    int                `json:"max_active_tickets"`
	TicketTTLNs  int64              `json:"ticket_ttl_ns"`
	MinCharge    policyMinCharge    `json:"min_charge"`
	OracleSource string             `json:"oracle_source"`
	DefaultRate  *policyRate        `json:"default_pricing,omitempty"`
	BuiltinTools policyBuiltinTools `json:"builtin_tools"`
	RateLimits   policyRateLimits   `json:"rate_limits"`
	Models       []policyModel      `json:"models"`
}

type policyMinCharge struct {
	OutputTokens uint64 `json:"output_tokens"`
	AlgoTxns     uint64 `json:"algo_txns"`
	// omitempty: an Algorand node, which can't set it, canonicalizes as it
	// did before the field, so its config_hash doesn't move.
	Lamports uint64 `json:"lamports,omitempty"`
}

type policyRate struct {
	InputRate     float64            `json:"input_rate"`
	OutputRate    float64            `json:"output_rate"`
	CacheReadRate float64            `json:"cache_read_rate"`
	LongContext   *policyLongContext `json:"long_context,omitempty"`
}

// policyLongContext is the long-context (high) tier projected into the policy
// hash. It is a pointer with omitempty so a config WITHOUT a tier drops the key
// entirely and canonicalizes byte-identically to a pre-tier binary — no fleet-wide
// config_hash churn on upgrade.
//
// Three of the four fields are raw config literals (resolved() copies them and
// never unit-converts), which is what keeps the fingerprint portable across an
// otherwise-identical fleet. CacheReadRate is the exception: when the operator
// omits the high-tier rate it is DERIVED from the base discount and the input
// step-up (carryCacheDiscount). That is still fleet-portable — Go's float64
// arithmetic and its shortest-representation encoder are both deterministic, so
// identical configs hash identically — but it means the fingerprint depends on
// that formula, and changing the formula would churn every tiered operator's
// config_hash with no config edit. Weigh that before touching it.
type policyLongContext struct {
	ThresholdTokens uint64  `json:"threshold_tokens"`
	InputRate       float64 `json:"input_rate"`
	OutputRate      float64 `json:"output_rate"`
	CacheReadRate   float64 `json:"cache_read_rate"`
}

type policyModel struct {
	ID               string             `json:"id"`
	InputRate        float64            `json:"input_rate"`
	OutputRate       float64            `json:"output_rate"`
	CacheReadRate    float64            `json:"cache_read_rate"`
	LongContext      *policyLongContext `json:"long_context,omitempty"`
	ContextWindow    uint64             `json:"context_window"`
	MaxOutputTokens  uint64             `json:"max_output_tokens"`
	MaxInputImages   uint64             `json:"max_input_images"`
	InputModalities  []string           `json:"input_modalities,omitempty"`
	OutputModalities []string           `json:"output_modalities,omitempty"`
	Reasoning        *policyReasoning   `json:"reasoning,omitempty"`
	ToolUse          *bool              `json:"tool_use,omitempty"`
	Tags             []string           `json:"tags,omitempty"`
	MaxActiveTickets int                `json:"max_active_tickets"`
	ExpiresAfterNs   int64              `json:"expires_after_ns"`
	Image            *policyImage       `json:"image,omitempty"`
	ImageTools       *policyImageTools  `json:"image_tools,omitempty"`

	// Retention is the advertised data-retention tier (inject.Retention*).
	// Filled by PolicyHash, not by policyModelFor — see the comment there.
	// omitempty, so a node with no signal hashes as if the field did not exist.
	Retention string `json:"retention,omitempty"`
}

type policyReasoning struct {
	Supported      bool     `json:"supported"`
	AllowedEfforts []string `json:"allowed_efforts,omitempty"`
	DefaultEffort  string   `json:"default_effort,omitempty"`
}

type policyImage struct {
	Backend string `json:"backend"`
	// Rate / EditRate (microUSDC per 1024x1024-std image) are the billing basis,
	// so they belong in the policy hash. omitempty drops a deliberately-free
	// (0) route.
	RateMicroUSDC     uint64 `json:"image_rate_micro_usdc,omitempty"`
	EditRateMicroUSDC uint64 `json:"image_edit_rate_micro_usdc,omitempty"`
	MaxN              int    `json:"max_n"`
}

type policyImageTools struct {
	Generation *policyImageTool `json:"generation,omitempty"`
	Edit       *policyImageTool `json:"edit,omitempty"`
}

type policyImageTool struct {
	Model string `json:"model"`
	// RateMicroUSDC (per 1024x1024-std image) is the per-tool billing basis.
	RateMicroUSDC uint64 `json:"image_rate_micro_usdc,omitempty"`
	MaxSize       string `json:"max_size,omitempty"`
	MaxQuality    string `json:"max_quality,omitempty"`
	MaxN          int    `json:"max_n"`
}

type policyBuiltinTools struct {
	Enabled       bool            `json:"enabled"`
	MaxIterations int             `json:"max_iterations"`
	WebSearch     policyToolKnobs `json:"web_search"`
	ImageSearch   policyToolKnobs `json:"image_search"`
	WebRead       policyWebRead   `json:"web_read"`
}

type policyToolKnobs struct {
	Enabled    bool   `json:"enabled"`
	MaxResults int    `json:"max_results"`
	SafeSearch string `json:"safe_search"`
	TimeoutNs  int64  `json:"timeout_ns"`
}

// policyWebRead deliberately carries neither max_download nor
// allow_private_targets:
//
//   - max_download is a resource budget, not a rate card. Converting a page
//     costs a large multiple of its size, so an operator on a small box tunes
//     it down — and two nodes serving an identical model catalogue at identical
//     prices must not fingerprint differently just because one has less RAM.
//     Including it would make the documented fleet-uniformity check read
//     heterogeneous hardware as policy drift.
//   - allow_private_targets is a localnet dev opt-out, like
//     allow_private_relay_targets: a dev node must hash the same as the
//     production node whose policy it mirrors.
//
// Both are still caller-visible at the margin (an oversize or private-resolving
// URL is refused), so this is a judgement call, not a tautology — but the hash
// answers "what does this node serve, at what price", and neither field moves
// that.
type policyWebRead struct {
	Enabled   bool  `json:"enabled"`
	MaxBytes  int   `json:"max_bytes"`
	TimeoutNs int64 `json:"timeout_ns"`
}

// policyRateLimits omits attestation_nonce. That bucket gates only freshness
// challenges, which no reference payer sends, and its default is non-zero, so
// adding it would change every operator's config_hash.
type policyRateLimits struct {
	Active            bool         `json:"active"`
	IdleEvictionNs    int64        `json:"idle_eviction_ns"`
	MaxKeys           int          `json:"max_keys"`
	ReservePerIP      policyBucket `json:"reserve_per_ip"`
	ReservePerAccount policyBucket `json:"reserve_per_account"`
	LLMPerIP          policyBucket `json:"llm_per_ip"`
	DiscoveryPerIP    policyBucket `json:"discovery_per_ip"`
	RelayPerIP        policyBucket `json:"relay_per_ip"`
}

type policyBucket struct {
	RPS   float64 `json:"rps"`
	Burst int     `json:"burst"`
}

// policyView projects the allow-listed policy fields out of HayaiConfig,
// normalizing through the resolver helpers. Nil-safe: a minimal config (nil
// Models map, nil pointers) yields a fully-populated zero-ish view.
func (h *HayaiConfig) policyView() policyView {
	v := policyView{
		RelayOnly:   h.RelayOnly,
		MaxActive:   h.MaxActiveTickets,
		TicketTTLNs: int64(h.TicketTTL),
		MinCharge: policyMinCharge{
			OutputTokens: h.MinCharge.OutputTokens,
			AlgoTxns:     h.MinCharge.AlgoTxns,
			Lamports:     h.MinCharge.Lamports,
		},
		OracleSource: h.Oracle.Source,
		BuiltinTools: policyBuiltinTools{
			Enabled:       h.BuiltinTools.IsEnabled(),
			MaxIterations: h.BuiltinTools.MaxIterations,
			WebSearch: policyToolKnobs{
				Enabled:    h.BuiltinTools.WebSearch.IsEnabled(),
				MaxResults: h.BuiltinTools.WebSearch.MaxResults,
				SafeSearch: h.BuiltinTools.WebSearch.SafeSearch,
				TimeoutNs:  int64(h.BuiltinTools.WebSearch.Timeout),
			},
			ImageSearch: policyToolKnobs{
				Enabled:    h.BuiltinTools.ImageSearch.IsEnabled(),
				MaxResults: h.BuiltinTools.ImageSearch.MaxResults,
				SafeSearch: h.BuiltinTools.ImageSearch.SafeSearch,
				TimeoutNs:  int64(h.BuiltinTools.ImageSearch.Timeout),
			},
			WebRead: policyWebRead{
				Enabled:   h.BuiltinTools.WebRead.IsEnabled(),
				MaxBytes:  h.BuiltinTools.WebRead.MaxBytes,
				TimeoutNs: int64(h.BuiltinTools.WebRead.Timeout),
			},
		},
		RateLimits: policyRateLimits{
			Active:            h.RateLimits.Active(),
			IdleEvictionNs:    int64(h.RateLimits.IdleEviction),
			MaxKeys:           h.RateLimits.MaxKeys,
			ReservePerIP:      bucketView(h.RateLimits.ReservePerIP),
			ReservePerAccount: bucketView(h.RateLimits.ReservePerAccount),
			LLMPerIP:          bucketView(h.RateLimits.LLMPerIP),
			DiscoveryPerIP:    bucketView(h.RateLimits.DiscoveryPerIP),
			RelayPerIP:        bucketView(h.RateLimits.RelayPerIP),
		},
	}
	if h.DefaultPricing != nil {
		r := h.DefaultPricing.resolved()
		v.DefaultRate = &policyRate{InputRate: r.InputRate, OutputRate: r.OutputRate, CacheReadRate: r.CacheReadRate, LongContext: policyLongContextFor(r)}
	}

	// Models as a slice sorted by id, so map-iteration order can't perturb
	// the hash.
	ids := make([]string, 0, len(h.Models))
	for id := range h.Models {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	v.Models = make([]policyModel, 0, len(ids))
	for _, id := range ids {
		v.Models = append(v.Models, h.policyModelFor(id))
	}
	return v
}

// policyModelFor builds the policy view of a single declared model, using the
// resolver helpers so inherited values collapse to their effective form.
func (h *HayaiConfig) policyModelFor(id string) policyModel {
	pm := policyModel{
		ID:               id,
		MaxActiveTickets: h.MaxActiveTicketsFor(id),
		ExpiresAfterNs:   int64(h.ExpiresAfterFor(id)),
	}
	if rate, ok := h.ResolveModelPricing(id); ok {
		pm.InputRate = rate.InputRate
		pm.OutputRate = rate.OutputRate
		pm.CacheReadRate = rate.CacheReadRate
		pm.LongContext = policyLongContextFor(rate)
	}
	if ctx, ok := h.ModelContextFor(id); ok {
		pm.ContextWindow = ctx.ContextWindow
		pm.MaxOutputTokens = ctx.MaxOutputTokens
		pm.MaxInputImages = ctx.MaxInputImages
		pm.InputModalities = sortedStrings(ctx.InputModalities)
		pm.OutputModalities = sortedStrings(ctx.OutputModalities)
		pm.Tags = sortedStrings(ctx.Tags)
		if ctx.ToolUse != nil {
			b := *ctx.ToolUse
			pm.ToolUse = &b
		}
		if ctx.Reasoning != nil {
			pm.Reasoning = &policyReasoning{
				Supported:      ctx.Reasoning.Supported,
				AllowedEfforts: sortedStrings(ctx.Reasoning.AllowedEfforts),
				DefaultEffort:  ctx.Reasoning.DefaultEffort,
			}
		}
	}
	if img, ok := h.ImageModelFor(id); ok {
		// Billing + capability only — the comfyui/comfyui_cloud template
		// paths are deployment-specific and intentionally omitted so the
		// hash stays portable across nodes.
		pm.Image = &policyImage{
			Backend:           img.Backend,
			RateMicroUSDC:     img.RateMicroUSDC(),
			EditRateMicroUSDC: img.EditRateMicroUSDC(),
			MaxN:              img.MaxN,
		}
	}
	if it, ok := h.ImageToolsFor(id); ok {
		var pit policyImageTools
		if it.Generation.IsEnabled() {
			pit.Generation = &policyImageTool{
				Model:         it.Generation.Model,
				RateMicroUSDC: it.Generation.RateMicroUSDC(),
				MaxSize:       it.Generation.MaxSize,
				MaxQuality:    it.Generation.MaxQuality,
				MaxN:          it.Generation.MaxN,
			}
		}
		if it.Edit.IsEnabled() {
			pit.Edit = &policyImageTool{
				Model:         it.Edit.Model,
				RateMicroUSDC: it.Edit.RateMicroUSDC(),
				MaxSize:       it.Edit.MaxSize,
				MaxQuality:    it.Edit.MaxQuality,
				MaxN:          it.Edit.MaxN,
			}
		}
		if pit.Generation != nil || pit.Edit != nil {
			pm.ImageTools = &pit
		}
	}
	return pm
}

func bucketView(b RateLimitBucket) policyBucket {
	return policyBucket{RPS: b.RPS, Burst: b.Burst}
}

// policyLongContextFor projects a resolved long-context tier for the policy hash,
// or nil when no tier is configured (LongContextThresholdTokens == 0). The nil
// return is what keeps a tier-less config's hash byte-identical across the upgrade
// — the omitempty pointer drops the key. The rates come from resolved() (raw
// config literals, never arithmetic), so the fingerprint stays portable.
func policyLongContextFor(r ResolvedPricing) *policyLongContext {
	if r.LongContextThresholdTokens == 0 {
		return nil
	}
	return &policyLongContext{
		ThresholdTokens: r.LongContextThresholdTokens,
		InputRate:       r.LongContextInputRate,
		OutputRate:      r.LongContextOutputRate,
		CacheReadRate:   r.LongContextCacheReadRate,
	}
}

// sortedStrings returns a sorted copy of in, or nil for an empty input — the
// listed string fields are sets (modalities, tags, allowed efforts) whose YAML
// ordering is not meaningful, so sorting keeps the hash stable under reorders.
func sortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
