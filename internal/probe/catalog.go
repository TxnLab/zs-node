/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DefaultCatalogURL is the models.dev aggregate model index. It publishes,
// per provider and model: cost (USD per 1M tokens — the same unit as
// zs.models[].pricing, so values land in the YAML unconverted), context and
// output limits, input/output modalities, reasoning + its effort taxonomy,
// and tool_call support.
const DefaultCatalogURL = "https://models.dev/api.json"

// catalogCacheFile is the on-disk snapshot name under Options.CacheDir.
const catalogCacheFile = "models.dev.json"

// catalogMaxAge is how long a cached snapshot is served without revalidating.
// Model pricing moves on the order of weeks; a day is plenty fresh and keeps
// repeated wizard runs offline-fast.
const catalogMaxAge = 24 * time.Hour

// catalogFetchTimeout bounds the catalog download. The catalog is an
// enrichment, never a requirement — on timeout the wizard proceeds without it.
const catalogFetchTimeout = 20 * time.Second

// Catalog is the parsed models.dev index, flattened for lookup.
type Catalog struct {
	// byID maps a normalized model id to EVERY provider's entry for it,
	// best-first. The same model is listed by its first-party vendor and by a
	// dozen resellers, and indexKeys strips the org prefix, so "grok-4.5" is
	// one key with eleven candidates behind it. They disagree on price, so the
	// list is kept whole and the winner is chosen at Lookup time — see prefer.
	byID map[string][]catalogEntry
	// providers is the provider-level metadata, keyed by models.dev provider
	// id, used to resolve prefer from the configured backend.
	providers map[string]catalogProvider
	// prefer is the models.dev provider id whose rate card this node's backend
	// actually bills against; "" means no match and Lookup falls back to the
	// richest-then-lowest-id entry.
	prefer string
}

// catalogProvider is one models.dev provider's own metadata (not its models).
type catalogProvider struct {
	ID string
	// Name is the display name ("xAI"), which is how a provider without an
	// `api` field is matched — see Catalog.PreferProvider.
	Name string
	// APIHost is the hostname of the provider's `api` base URL, lowercased.
	// Empty when the provider publishes no `api` (xai is one such).
	APIHost string
}

// catalogEntry is one model as models.dev describes it.
type catalogEntry struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Family   string `json:"family"`
	Provider string `json:"-"` // filled from the enclosing provider key

	Reasoning        bool `json:"reasoning"`
	ToolCall         bool `json:"tool_call"`
	Attachment       bool `json:"attachment"`
	OpenWeights      bool `json:"open_weights"`
	ReasoningOptions []struct {
		Type   string   `json:"type"`
		Values []string `json:"values"`
	} `json:"reasoning_options"`

	Modalities struct {
		Input  []string `json:"input"`
		Output []string `json:"output"`
	} `json:"modalities"`

	Limit struct {
		Context uint64 `json:"context"`
		Output  uint64 `json:"output"`
	} `json:"limit"`

	Cost *struct {
		Input     float64  `json:"input"`
		Output    float64  `json:"output"`
		CacheRead *float64 `json:"cache_read"`
		// Tiers is models.dev's structured multi-tier representation. Each entry
		// carries a high rate set plus a `tier` descriptor; we consume only the
		// CONTEXT tier (type == "context"), whose `size` is the prompt-token
		// threshold at/above which the high rates apply — the xAI/Grok context
		// cliff. (models.dev also mirrors this in a `context_over_<N>k` convenience
		// object whose threshold lives only in its key name; we ignore it and read
		// the explicit `size` from the structured tier here.)
		Tiers []struct {
			Input     float64  `json:"input"`
			Output    float64  `json:"output"`
			CacheRead *float64 `json:"cache_read"`
			Tier      struct {
				Type string `json:"type"`
				Size uint64 `json:"size"`
			} `json:"tier"`
		} `json:"tiers"`
	} `json:"cost"`
}

// score ranks how informative an entry is, so the flattener keeps the richest
// duplicate when the same model id appears under several providers.
func (e catalogEntry) score() int {
	n := 0
	if e.Limit.Context > 0 {
		n += 2
	}
	if e.Limit.Output > 0 {
		n++
	}
	if e.Cost != nil {
		n += 2
	}
	if len(e.Modalities.Input) > 0 {
		n++
	}
	if e.Family != "" {
		n++
	}
	return n
}

// pricing projects the entry's cost onto the node's Pricing shape. USD per 1M
// on both sides, so this is a straight copy — plus the long-context (surcharge)
// tier when the catalog declares one.
func (e catalogEntry) pricing() *Pricing {
	if e.Cost == nil {
		return nil
	}
	p := &Pricing{Input: e.Cost.Input, Output: e.Cost.Output, CacheRead: e.Cost.CacheRead}
	// Long-context (surcharge) tier: take the first CONTEXT-typed tier (our config
	// supports a single tier). A zero size is not a usable threshold, so skip it.
	for _, t := range e.Cost.Tiers {
		if !strings.EqualFold(t.Tier.Type, "context") || t.Tier.Size == 0 {
			continue
		}
		p.LongContext = &LongContextPricing{
			ThresholdTokens: t.Tier.Size,
			Input:           t.Input,
			Output:          t.Output,
			CacheRead:       t.CacheRead,
		}
		break
	}
	return p
}

// reasoning projects the entry's reasoning flags onto the node's shape. The
// effort taxonomy comes from the "effort" reasoning option when present.
func (e catalogEntry) reasoning() *Reasoning {
	if !e.Reasoning {
		return &Reasoning{Supported: false}
	}
	return &Reasoning{Supported: true, AllowedEfforts: e.effortValues()}
}

// effortValues is the effort taxonomy this card documents, verbatim: the
// "effort"-typed reasoning option's values. Empty for a non-reasoning model, and
// for a card that names no effort option (models.dev carries a few reasoning
// models with an empty reasoning_options — missing curation, not a claim).
func (e catalogEntry) effortValues() []string {
	if !e.Reasoning {
		return nil
	}
	for _, opt := range e.ReasoningOptions {
		if strings.EqualFold(opt.Type, "effort") && len(opt.Values) > 0 {
			return opt.Values
		}
	}
	return nil
}

// effortLadder is the tier list the PROBE should walk for this model. Empty
// means the card bounds nothing and the probe falls back to its built-in
// taxonomy — "no bound", not "no tiers".
//
// It is effortValues plus the off switch, because models.dev splits one
// question across two shapes: `effort` enumerates the depth tiers, `toggle`
// says reasoning can be turned OFF, and a card carrying both names the disable
// state in neither's values. (xai's cards happen to use the other spelling —
// grok-4.3 lists "none" as an effort value, grok-4.5 lists no off switch at all
// because it can't be disabled.) Bounding the ladder to the effort values alone
// would stop probing the disable knob on every toggle-shaped card and quietly
// cost those models a setting they have. Both spellings are appended because
// backends disagree on which one they take and usually reject the other — the
// same reason effortTiers carries both.
//
// Deliberately NOT folded into effortValues: this widens the set of tiers the
// probe ASKS about, which is free, whereas widening what the catalog CLAIMS
// would advertise an unverified tier on the passive path.
func (e catalogEntry) effortLadder() []string {
	values := e.effortValues()
	if len(values) == 0 {
		return nil
	}
	hasToggle := false
	for _, opt := range e.ReasoningOptions {
		if strings.EqualFold(opt.Type, "toggle") {
			hasToggle = true
			break
		}
	}
	if !hasToggle {
		return values
	}
	ladder := append([]string(nil), values...)
	for _, off := range []string{"off", "none"} {
		if !containsFold(ladder, off) {
			ladder = append(ladder, off)
		}
	}
	return ladder
}

// containsFold reports case-insensitive membership.
func containsFold(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

// LoadCatalog fetches (or reads from cache) and parses the model index.
// Returns nil with no error when the catalog is unavailable — it is strictly
// an enrichment layer, so every caller must tolerate its absence.
func LoadCatalog(ctx context.Context, url, cacheDir string, hc *http.Client) (*Catalog, error) {
	if url == "" {
		url = DefaultCatalogURL
	}
	if raw, ok := readCatalogCache(cacheDir); ok {
		if cat, err := parseCatalog(raw); err == nil {
			return cat, nil
		}
		// A corrupt-but-fresh cache must not disable enrichment until it ages
		// out — treat a bad parse like a cache miss and re-fetch below.
	}
	if hc == nil {
		hc = &http.Client{Timeout: catalogFetchTimeout}
	}
	fetchCtx, cancel := context.WithTimeout(ctx, catalogFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch model catalog: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch model catalog: HTTP %d", resp.StatusCode)
	}
	// 32 MiB ceiling: the real index is a few MB and this is a CLI-time
	// download, but an unbounded ReadAll on a redirected URL is not something
	// to leave open.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("read model catalog: %w", err)
	}
	cat, err := parseCatalog(raw)
	if err != nil {
		return nil, err
	}
	writeCatalogCache(cacheDir, raw)
	return cat, nil
}

// parseCatalog flattens the provider→model nesting into a normalized-id index,
// keeping every provider's variant of a model rather than collapsing to one.
//
// Ordering is fully deterministic — provider ids are walked sorted and each
// key's candidates are sorted by (score desc, provider id asc). Ranging over
// the decoded maps directly would make the winner depend on Go's randomized
// map iteration, so the same catalog could price the same model differently on
// every run.
func parseCatalog(raw []byte) (*Catalog, error) {
	var providers map[string]struct {
		Name   string                  `json:"name"`
		API    string                  `json:"api"`
		Models map[string]catalogEntry `json:"models"`
	}
	if err := json.Unmarshal(raw, &providers); err != nil {
		return nil, fmt.Errorf("parse model catalog: %w", err)
	}
	cat := &Catalog{
		byID:      map[string][]catalogEntry{},
		providers: map[string]catalogProvider{},
	}
	for _, providerID := range slices.Sorted(maps.Keys(providers)) {
		p := providers[providerID]
		cat.providers[providerID] = catalogProvider{
			ID:      providerID,
			Name:    p.Name,
			APIHost: hostOf(p.API),
		}
		for _, modelID := range slices.Sorted(maps.Keys(p.Models)) {
			entry := p.Models[modelID]
			if entry.ID == "" {
				entry.ID = modelID
			}
			entry.Provider = providerID
			for _, key := range indexKeys(entry.ID) {
				cat.byID[key] = append(cat.byID[key], entry)
			}
		}
	}
	for key, entries := range cat.byID {
		slices.SortStableFunc(entries, func(a, b catalogEntry) int {
			if d := b.score() - a.score(); d != 0 {
				return d
			}
			return strings.Compare(a.Provider, b.Provider)
		})
		cat.byID[key] = entries
	}
	if len(cat.byID) == 0 {
		return nil, fmt.Errorf("parse model catalog: no models found")
	}
	return cat, nil
}

// hostOf returns the lowercased hostname of a URL, or "" if it has none. A
// bare host with no scheme ("api.x.ai/v1") does not parse into Hostname(), so
// it gets a scheme first.
func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "//") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// PreferProvider records which models.dev provider this node's backend actually
// bills against, so Lookup returns that provider's rate card instead of an
// arbitrary reseller's. Returns the resolved provider id, or "" when nothing
// matched (in which case Lookup keeps its richest-entry behavior).
//
// Two signals, because neither covers the catalog on its own:
//
//   - baseURL vs the provider's own `api` host. Catches the aggregators
//     (openrouter.ai, zenmux.ai, opencode.ai, ...), which all publish one.
//   - vendor — the display name identify() derives from knownGateways — against
//     the provider's `name` or `id`. Required because several first-party
//     vendors publish NO `api` field at all: xai's live entry is just
//     {id, env, npm, name, doc}, so the host path can never match it.
func (c *Catalog) PreferProvider(baseURL, vendor string) string {
	if c == nil {
		return ""
	}
	c.prefer = ""
	if host := hostOf(baseURL); host != "" {
		for _, id := range slices.Sorted(maps.Keys(c.providers)) {
			if h := c.providers[id].APIHost; h != "" && h == host {
				c.prefer = id
				return c.prefer
			}
		}
	}
	if vendor = strings.TrimSpace(vendor); vendor != "" {
		for _, id := range slices.Sorted(maps.Keys(c.providers)) {
			p := c.providers[id]
			if strings.EqualFold(p.ID, vendor) || strings.EqualFold(p.Name, vendor) {
				c.prefer = id
				return c.prefer
			}
		}
	}
	return c.prefer
}

// Len reports how many distinct lookup keys the catalog holds. Used by the
// wizard's status line.
func (c *Catalog) Len() int {
	if c == nil {
		return 0
	}
	return len(c.byID)
}

// quantSuffixRe strips the quantization / format decorations operators and
// runtimes bolt onto a served model id — "-Q4_K_M", "-AWQ", "-GPTQ-Int4",
// "-FP8", "@8bit", ":q4_0" — so a locally-served quant still matches its
// upstream model card.
var quantSuffixRe = regexp.MustCompile(`(?i)[-_@:.]?(q\d+(_[a-z0-9]+)*|iq\d+[a-z0-9_]*|awq|gptq|gguf|fp8|fp16|bf16|int4|int8|\d+bit|mlx)$`)

// indexKeys returns every normalized spelling a model id should be findable
// under: the full id, the id without its org prefix, and both with quant
// decorations stripped. Ollama's ":latest" tag is dropped too.
func indexKeys(id string) []string {
	base := strings.ToLower(strings.TrimSpace(id))
	if base == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.Trim(s, "-_:. ")
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}

	variants := []string{base}
	if trimmed := strings.TrimSuffix(base, ":latest"); trimmed != base {
		variants = append(variants, trimmed)
	}
	for _, v := range variants {
		add(v)
		// Without the org prefix ("qwen/qwen3-8b" → "qwen3-8b"), which is how
		// gateways and local runtimes usually spell the same model.
		if i := strings.LastIndex(v, "/"); i >= 0 && i+1 < len(v) {
			add(v[i+1:])
		}
	}
	// Quant-stripped forms, applied repeatedly so "-gguf-q4_k_m" collapses.
	for _, v := range append([]string{}, out...) {
		stripped := v
		for i := 0; i < 3; i++ {
			next := quantSuffixRe.ReplaceAllString(stripped, "")
			if next == stripped {
				break
			}
			stripped = next
		}
		add(stripped)
	}
	return out
}

// Lookup finds the catalog entry for a served model id, trying progressively
// looser spellings. Returns nil when nothing matches — an unmatched id simply
// falls through to whatever the probe and the runner established.
//
// Two passes, because a preferred provider must win over a looser spelling
// from some other provider: the preferred provider's card is the one the
// operator is actually billed against, and the resellers listing the same
// model disagree with it on price. With no preference (or no match for it) the
// second pass restores the original behavior — the richest entry under the
// tightest matching spelling, ties broken by provider id so it never varies
// between runs.
func (c *Catalog) Lookup(id string) *catalogEntry {
	if c == nil {
		return nil
	}
	keys := indexKeys(id)
	if c.prefer != "" {
		for _, key := range keys {
			for _, e := range c.byID[key] {
				if e.Provider == c.prefer {
					return &e
				}
			}
		}
	}
	for _, key := range keys {
		if entries := c.byID[key]; len(entries) > 0 {
			return &entries[0]
		}
	}
	return nil
}

// readCatalogCache returns a cached snapshot when one exists and is fresh.
func readCatalogCache(dir string) ([]byte, bool) {
	if dir == "" {
		return nil, false
	}
	path := filepath.Join(dir, catalogCacheFile)
	info, err := os.Stat(path)
	if err != nil || time.Since(info.ModTime()) > catalogMaxAge {
		return nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}

// writeCatalogCache stores a snapshot best-effort. A failure here is silent:
// the catalog is already in hand, and a read-only cache dir must not fail the
// wizard.
func writeCatalogCache(dir string, raw []byte) {
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	tmp := filepath.Join(dir, catalogCacheFile+".tmp")
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, filepath.Join(dir, catalogCacheFile))
}

// applyCatalog folds a catalog entry into a model at OriginCatalog — the
// weakest layer above HuggingFace, so anything the runtime or a probe
// established already wins.
func applyCatalog(m *Model, e *catalogEntry) {
	if e == nil {
		return
	}
	m.CatalogID = e.Provider + "/" + e.ID
	m.catalogSaidToolUse = e.ToolCall
	// Outside claim(), like catalogSaidToolUse: probeReasoning replaces
	// m.Reasoning wholesale, and this has to survive that to bound its ladder.
	m.catalogEfforts = e.effortLadder()

	if e.Limit.Context > 0 && m.claim("context_window", OriginCatalog) {
		m.ContextWindow = e.Limit.Context
	}
	if e.Limit.Output > 0 && m.claim("max_output_tokens", OriginCatalog) {
		m.MaxOutputTokens = e.Limit.Output
	}
	if len(e.Modalities.Input) > 0 && m.claim("input_modalities", OriginCatalog) {
		m.InputModalities = normalizeModalities(e.Modalities.Input)
	}
	if len(e.Modalities.Output) > 0 && m.claim("output_modalities", OriginCatalog) {
		m.OutputModalities = normalizeModalities(e.Modalities.Output)
	}
	if m.claim("tool_use", OriginCatalog) {
		m.ToolUse = boolPtr(e.ToolCall)
	}
	if m.claim("reasoning", OriginCatalog) {
		m.Reasoning = e.reasoning()
	}
	if e.Family != "" && m.claim("family", OriginCatalog) {
		m.Family = e.Family
	}
	if p := e.pricing(); p != nil {
		m.UpstreamCost = p
	}
}

// modalityAllowed is the set the node's config understands
// (config.ModelContextConfig documents text | image | audio | video). The
// catalog also uses "pdf", which has no node-side meaning.
var modalityAllowed = map[string]bool{"text": true, "image": true, "audio": true, "video": true}

// normalizeModalities filters a catalog modality list down to the values the
// node's config accepts, always keeping "text" first when present.
func normalizeModalities(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range in {
		v := strings.ToLower(strings.TrimSpace(m))
		if !modalityAllowed[v] || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	// Keep "text" leading for readability; the node treats the list as a set.
	if seen["text"] && out[0] != "text" {
		reordered := []string{"text"}
		for _, v := range out {
			if v != "text" {
				reordered = append(reordered, v)
			}
		}
		out = reordered
	}
	return out
}
