/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/llm"
)

// An aggregator serves one model id from SEVERAL upstream endpoints, each with
// its own rate card, and picks one per request. Every catalog that quotes a
// single figure for such a model quotes one of the cheap ones:
//
//	google/gemini-3.7-flash, measured 2026-08:
//	  models.dev "openrouter"          in $0.375/M   out $1.875/M
//	  OpenRouter /v1/models headline   in $0.375/M   out $1.875/M
//	  OpenRouter /endpoints, 6 live    in $0.1875–$1.35/M, out $0.9375–$6.75/M
//
// The node signs ONE rate onto a ticket and the operator pays whatever endpoint
// actually served the request, so pricing from either single figure loses money
// on every request routed to a dearer endpoint — 3.6x here, silently and
// indefinitely. Two identical calls during that measurement landed on different
// endpoints and cost $0.00186 and $0.00924.
//
// Hence: price from the WORST endpoint. The operator can always lower it.

// openRouterEndpointsPath builds the per-model endpoints path. The model id has
// a slash in it (`google/gemini-3.7-flash`) and OpenRouter wants it as two path
// segments, so each is escaped separately — url.PathEscape on the whole id would
// encode the separator and 404.
func openRouterEndpointsPath(modelID string) string {
	parts := strings.Split(modelID, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "/models/" + strings.Join(parts, "/") + "/endpoints"
}

// IsOpenRouter reports whether a base URL points at OpenRouter, and therefore
// whether OpenRouterWorstCasePricing can say anything about it. It asks
// inject.InferDialect rather than matching here, so the wizard's pricing and
// the node's OpenRouter privacy pin can never disagree about which URL is
// OpenRouter.
func IsOpenRouter(baseURL string) bool {
	return inject.InferDialect(baseURL) == inject.DialectOpenRouter
}

// GatewayRates is the worst-case rate card across every endpoint serving one
// model, plus the spread it was derived from so the wizard can show the
// operator what they are being protected against.
type GatewayRates struct {
	// Pricing carries the worst-case rates, in USD per 1M tokens — the same
	// unit as Pricing everywhere else in this package.
	Pricing Pricing
	// Endpoints is how many endpoints served the model.
	Endpoints int
	// MinInput / MaxInput bound the input rate across endpoints, USD per 1M.
	// Equal when every endpoint agrees.
	MinInput, MaxInput float64
	// Cards is each endpoint's own input and output rate, USD per 1M. The
	// minimums above can come from different endpoints, so a rate that clears
	// both of them may still be below every endpoint's card; only the pairs
	// answer whether one endpoint is covered.
	Cards []EndpointRate
	// MinContext is the smallest context window any endpoint offers. Routing to
	// a shorter endpoint would reject a request the node already sized and sold,
	// so the smallest is the only safe number to advertise. 0 when unreported.
	MinContext uint64
}

// EndpointRate is one endpoint's rate card, USD per 1M tokens. Output is 0
// when the endpoint publishes no output rate.
type EndpointRate struct {
	Input, Output float64
	// Tier is OpenRouter's service_tier: "" for the standard tier, "flex" or
	// "priority". A request reaches a tier endpoint only when it asks for one
	// (OpenRouter's routing docs), so the tier decides whether the card is a
	// price the node can be charged.
	Tier string
	// Status is OpenRouter's endpoint status: 0 when serving, negative when
	// degraded or down.
	Status int
	// Above is the card's rates for prompts of at least MinPromptTokens, in
	// ascending threshold order as published.
	Above []TierRate
}

// TierRate is an endpoint's rates for prompts of at least MinPromptTokens,
// USD per 1M tokens.
type TierRate struct {
	MinPromptTokens uint64
	Input, Output   float64
}

// Spread reports whether the endpoints disagree on price enough to be worth
// telling the operator about.
func (g GatewayRates) Spread() bool { return g.MaxInput > g.MinInput }

// perTokenToPer1M converts one of OpenRouter's per-token USD strings
// ("0.000000375") to USD per 1M ("0.375").
//
// The values are JSON *strings*, not numbers, and every other rate in this
// package is per 1M. Both facts are easy to miss and either one alone
// mis-prices by six orders of magnitude in a direction that still looks
// plausible in a config file, so this conversion is pinned by a test against
// the measured pair.
//
// A nil pointer (JSON null — OpenRouter uses it for a rate that doesn't apply),
// an unparseable string, or a negative value all return ok=false.
func perTokenToPer1M(v *string) (float64, bool) {
	if v == nil {
		return 0, false
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(*v), 64)
	if err != nil || f < 0 {
		return 0, false
	}
	return f * 1e6, true
}

// openRouterEndpoint is one entry of /models/{id}/endpoints.
type openRouterEndpoint struct {
	ContextLength uint64  `json:"context_length"`
	Status        int     `json:"status"`
	ServiceTier   *string `json:"service_tier"`
	Pricing       struct {
		Prompt         *string `json:"prompt"`
		Completion     *string `json:"completion"`
		InputCacheRead *string `json:"input_cache_read"`
		// Overrides replace the card's rates above a prompt size, or within a
		// UTC time window; only the prompt-size ones are read.
		Overrides []struct {
			MinPromptTokens uint64  `json:"min_prompt_tokens"`
			Prompt          *string `json:"prompt"`
			Completion      *string `json:"completion"`
		} `json:"overrides"`
	} `json:"pricing"`
}

// card is the endpoint's own EndpointRate, given its usable input rate.
func (e openRouterEndpoint) card(in float64) EndpointRate {
	c := EndpointRate{Input: in, Status: e.Status}
	if e.ServiceTier != nil {
		c.Tier = *e.ServiceTier
	}
	if out, ok := perTokenToPer1M(e.Pricing.Completion); ok {
		c.Output = out
	}
	for _, o := range e.Pricing.Overrides {
		if o.MinPromptTokens == 0 {
			continue
		}
		t := TierRate{MinPromptTokens: o.MinPromptTokens, Input: c.Input, Output: c.Output}
		if v, ok := perTokenToPer1M(o.Prompt); ok {
			t.Input = v
		}
		if v, ok := perTokenToPer1M(o.Completion); ok {
			t.Output = v
		}
		c.Above = append(c.Above, t)
	}
	return c
}

// worstCase folds a model's endpoints into one rate card.
//
// Input and output take the maximum, which is the whole point. Cache-read takes
// the maximum only over endpoints that PUBLISH one: an endpoint with no
// cache-read rate doesn't cache, so it reports cached_tokens: 0 and the rate
// never applies there. Folding those in as "full input rate" would drag
// cache_read_rate up to input_rate, and config resolution treats that as no
// discount at all — silently deleting the discount on every multi-endpoint
// model. When no endpoint publishes one, CacheRead stays nil, which is the
// same "no discount declared" the catalog path produces.
//
// Endpoints are not filtered by status: every endpoint observed carried
// status 0 and the other values are undocumented, so excluding an unrecognized
// one risks dropping an endpoint that can still serve — the direction that
// costs the operator money.
func worstCase(eps []openRouterEndpoint) (GatewayRates, bool) {
	var g GatewayRates
	var haveIn, haveCache bool
	for _, e := range eps {
		in, okIn := perTokenToPer1M(e.Pricing.Prompt)
		if !okIn {
			// No usable input rate: nothing to compare, and adopting a card we
			// can't read would understate the worst case.
			continue
		}
		g.Endpoints++
		if !haveIn || in < g.MinInput {
			g.MinInput = in
		}
		if !haveIn || in > g.MaxInput {
			g.MaxInput = in
		}
		haveIn = true
		g.Pricing.Input = g.MaxInput

		card := e.card(in)
		if card.Output > g.Pricing.Output {
			g.Pricing.Output = card.Output
		}
		g.Cards = append(g.Cards, card)
		if cr, ok := perTokenToPer1M(e.Pricing.InputCacheRead); ok {
			if !haveCache || cr > *g.Pricing.CacheRead {
				g.Pricing.CacheRead = &cr
			}
			haveCache = true
		}
		if e.ContextLength > 0 && (g.MinContext == 0 || e.ContextLength < g.MinContext) {
			g.MinContext = e.ContextLength
		}
	}
	if !haveIn {
		return GatewayRates{}, false
	}
	// A cache-read rate at or above the input rate is not a discount, and the
	// node's config validator rejects it outright. Drop it rather than emit a
	// config that fails to load.
	if g.Pricing.CacheRead != nil && *g.Pricing.CacheRead >= g.Pricing.Input {
		g.Pricing.CacheRead = nil
	}
	return g, true
}

// OpenRouterWorstCasePricing fetches per-endpoint rate cards for each model id
// and returns the worst case per id. Ids that can't be resolved are absent from
// the map rather than erroring: this is an improvement over the catalog price,
// never a precondition for running the wizard, so every failure falls back to
// whatever the catalog already supplied.
//
// One request per id, so callers must pass only the models the operator
// actually selected — the full catalog is hundreds of entries.
func OpenRouterWorstCasePricing(ctx context.Context, t Target, ids []string) map[string]GatewayRates {
	if len(ids) == 0 {
		return nil
	}
	base := strings.TrimSuffix(t.BaseURL, "/")
	out := make(map[string]GatewayRates, len(ids))
	for _, id := range ids {
		res := t.at("gateway_pricing").forModel(id).get(ctx, base+openRouterEndpointsPath(id))
		if !res.ok() {
			continue
		}
		var body struct {
			Data struct {
				Endpoints []openRouterEndpoint `json:"endpoints"`
			} `json:"data"`
		}
		if err := json.Unmarshal(res.Body, &body); err != nil {
			continue
		}
		if g, ok := worstCase(body.Data.Endpoints); ok {
			out[id] = g
		}
	}
	return out
}

// OpenRouterZDRRates reads OpenRouter's public list of zero-data-retention
// endpoints at base + "/endpoints/zdr" and folds each model's entries into one
// rate card, keyed by OpenRouter's model id. A node that pins ZDR on every
// request routes only to these endpoints, so they are the prices it pays; the
// per-model /endpoints list also holds endpoints the pin rules out, often the
// cheapest ones.
//
// The listing is fetched without the API key, as the boot coverage check
// fetches it (llm.VerifyOpenRouterZDRCoverage). An unreadable or empty listing
// is an error, never an empty map: incomplete is not absent.
func OpenRouterZDRRates(ctx context.Context, client *http.Client, base string) (map[string]GatewayRates, error) {
	if client == nil {
		client = &http.Client{Timeout: llm.ZDRCoverageTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+"/endpoints/zdr", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("zdr endpoint listing: HTTP %d", resp.StatusCode)
	}
	var body struct {
		Data []struct {
			ModelID string `json:"model_id"`
			openRouterEndpoint
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, zdrListingLimit)).Decode(&body); err != nil {
		return nil, fmt.Errorf("zdr endpoint listing: %w", err)
	}
	if len(body.Data) == 0 {
		return nil, errors.New("zdr endpoint listing is empty")
	}
	if llm.IsPaginated(resp.Header) {
		return nil, errors.New("zdr endpoint listing is paginated, so a model's endpoints may be cut short")
	}
	byModel := map[string][]openRouterEndpoint{}
	for _, e := range body.Data {
		byModel[e.ModelID] = append(byModel[e.ModelID], e.openRouterEndpoint)
	}
	out := make(map[string]GatewayRates, len(byModel))
	for id, eps := range byModel {
		if g, ok := worstCase(eps); ok {
			out[id] = g
		}
	}
	return out, nil
}

// zdrListingLimit bounds the listing read. It held about 1,100 endpoints at
// roughly 1 KiB each when measured (2026-11).
const zdrListingLimit = 32 << 20

// WithCatalogLongContext carries a catalog long-context (surcharge) tier onto
// worst-case gateway rates, scaled by how far the base input rate moved.
//
// /endpoints publishes no context tiers, so the tier can only come from the
// catalog — but a catalog tier sits beside the catalog's CHEAP base rate, and
// pairing it unscaled with a 3.6x worst-case base would advertise a "surcharge"
// BELOW the base rate, which config validation rejects outright. Dropping the
// tier instead would silently forfeit the surcharge on the 48 catalog models
// that declare one.
//
// Scaling is measured rather than assumed: an endpoint applies ONE multiplier to
// its whole card. Across the six endpoints serving google/gemini-3.7-flash,
// completion/prompt was exactly 5.0 and cache_read/prompt exactly 0.1 on every
// one, while the cards themselves spanned 7.2x. So the dear endpoint's tier is
// its own base times the ratio the catalog's tier bore to the catalog's base.
//
// The tier's CacheRead is deliberately left nil: config.ModelPricing.resolved()
// already carries the base discount forward scaled by the input step-up — the
// same rule — so restating it here would only give the two a way to drift.
func (g GatewayRates) WithCatalogLongContext(catalog *Pricing) GatewayRates {
	if catalog == nil || catalog.LongContext == nil || catalog.Input <= 0 || g.Pricing.Input <= 0 {
		return g
	}
	lc := LongContextPricing{
		ThresholdTokens: catalog.LongContext.ThresholdTokens,
		Input:           catalog.LongContext.Input,
		Output:          catalog.LongContext.Output,
	}
	if factor := g.Pricing.Input / catalog.Input; factor > 1 {
		lc.Input *= factor
		lc.Output *= factor
	}
	// A tier BELOW the base is not a surcharge. Equal is fine and is kept —
	// config.validateLongContextPricing draws the line the same way (it rejects
	// only `high < base`), so tightening this to `<=` here would discard a tier
	// the node would have accepted. The scaling above can't produce a low tier
	// (the catalog's own tier is >= its base, and both sides scale by the same
	// factor), but a malformed catalog entry could, and rejecting it here beats
	// emitting a file the daemon then refuses to load.
	if lc.Input < g.Pricing.Input {
		return g
	}
	g.Pricing.LongContext = &lc
	return g
}

// ApplyGatewayRates folds fetched worst-case rate cards into the report and
// returns one operator-facing note per model whose endpoints disagreed on price.
//
// It lives here rather than in the wizard because it has to record WHERE the
// values came from: describeOrigins writes the generated config's
// "# discovered by:" breadcrumb from Model.Origins, so lowering a context
// window without stamping OriginGateway would credit models.dev for a number it
// never supplied. setOrigin is package-private, which is the constraint that
// puts this function on this side of the boundary.
//
// Ids absent from rates are left exactly as the catalog set them.
func ApplyGatewayRates(rep *Report, rates map[string]GatewayRates) []string {
	if rep == nil || len(rates) == 0 {
		return nil
	}
	var notes []string
	for i := range rep.Models {
		m := &rep.Models[i]
		g, ok := rates[m.ID]
		if !ok {
			continue
		}
		merged := g.WithCatalogLongContext(m.UpstreamCost)
		m.UpstreamCost = &merged.Pricing
		if note := merged.SpreadNote(m.ID); note != "" {
			notes = append(notes, note)
		}
		// Adopt the smallest endpoint window only when it LOWERS what would
		// otherwise be advertised. Selling a reserve sized to a window the
		// routed endpoint does not have is a request the payer already paid for;
		// raising one on a gateway's say-so has no such justification.
		if g.MinContext > 0 && (m.ContextWindow == 0 || g.MinContext < m.ContextWindow) {
			m.ContextWindow = g.MinContext
			m.setOrigin("context_window", OriginGateway)
		}
	}
	return notes
}

// SpreadNote renders the operator-facing explanation of why a model was priced
// above its catalog rate. Empty when the endpoints agree and there is nothing
// to explain.
func (g GatewayRates) SpreadNote(modelID string) string {
	if !g.Spread() {
		return ""
	}
	return fmt.Sprintf("%s: %d upstream endpoints, input $%.4g–$%.4g per 1M — priced from the worst case, "+
		"because the gateway picks one per request.", modelID, g.Endpoints, g.MinInput, g.MaxInput)
}
