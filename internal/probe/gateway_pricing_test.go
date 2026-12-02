/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func strPtr(s string) *string { return &s }

// gemini37FlashEndpoints is the live /models/google/gemini-3.7-flash/endpoints
// payload, trimmed to the fields this code reads. Six endpoints spanning 7.2x.
const gemini37FlashEndpoints = `{"data":{"endpoints":[
 {"provider_name":"Google","status":0,"context_length":1048576,"pricing":{"prompt":"0.000000375","completion":"0.000001875","input_cache_read":"0.0000000375"}},
 {"provider_name":"Google","status":0,"context_length":1048576,"pricing":{"prompt":"0.0000001875","completion":"0.0000009375","input_cache_read":"0.00000001875"}},
 {"provider_name":"Google","status":0,"context_length":1048576,"pricing":{"prompt":"0.000000675","completion":"0.000003375","input_cache_read":"0.0000000675"}},
 {"provider_name":"Google AI Studio","status":0,"context_length":1048576,"pricing":{"prompt":"0.00000075","completion":"0.00000375","input_cache_read":"0.000000075"}},
 {"provider_name":"Google AI Studio","status":0,"context_length":1048576,"pricing":{"prompt":"0.000000375","completion":"0.000001875","input_cache_read":"0.0000000375"}},
 {"provider_name":"Google AI Studio","status":0,"context_length":524288,"pricing":{"prompt":"0.00000135","completion":"0.00000675","input_cache_read":"0.000000135"}}
]}}`

func endpointsOf(t *testing.T, body string) []openRouterEndpoint {
	t.Helper()
	var b struct {
		Data struct {
			Endpoints []openRouterEndpoint `json:"endpoints"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &b); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return b.Data.Endpoints
}

// TestPerTokenToPer1M is the unit conversion the whole feature rests on.
// OpenRouter quotes per-TOKEN USD as JSON strings; every rate in this package
// is per 1M. Getting it wrong mis-prices by 1e6 in a direction that still looks
// like a plausible number in a config file, so the measured pair is pinned
// literally rather than derived.
func TestPerTokenToPer1M(t *testing.T) {
	// google/gemini-3.7-flash, endpoint 0, measured 2026-08.
	if got, ok := perTokenToPer1M(strPtr("0.000000375")); !ok || math.Abs(got-0.375) > 1e-9 {
		t.Errorf("per-token 0.000000375 = %v (ok=%v), want 0.375 USD per 1M", got, ok)
	}
	// openai/gpt-4.1-mini, Azure endpoint.
	if got, ok := perTokenToPer1M(strPtr("0.0000004")); !ok || math.Abs(got-0.4) > 1e-9 {
		t.Errorf("per-token 0.0000004 = %v (ok=%v), want 0.4 USD per 1M", got, ok)
	}
	// A zero rate is a real value (free), not an absence.
	if got, ok := perTokenToPer1M(strPtr("0")); !ok || got != 0 {
		t.Errorf("0 = %v (ok=%v), want 0 accepted as free", got, ok)
	}
	for _, bad := range []*string{nil, strPtr(""), strPtr("free"), strPtr("-1")} {
		if _, ok := perTokenToPer1M(bad); ok {
			t.Errorf("%v should not parse as a rate", bad)
		}
	}
}

// TestWorstCase_RealGeminiSpread is the case that motivated the feature: both
// catalogs quote $0.375/M for this model while an operator can be routed to the
// $1.35/M endpoint.
func TestWorstCase_RealGeminiSpread(t *testing.T) {
	g, ok := worstCase(endpointsOf(t, gemini37FlashEndpoints))
	if !ok {
		t.Fatal("worstCase returned !ok on a well-formed payload")
	}
	if math.Abs(g.Pricing.Input-1.35) > 1e-9 {
		t.Errorf("input = %v, want the WORST endpoint 1.35 (models.dev says 0.375)", g.Pricing.Input)
	}
	if math.Abs(g.Pricing.Output-6.75) > 1e-9 {
		t.Errorf("output = %v, want 6.75", g.Pricing.Output)
	}
	if g.Pricing.CacheRead == nil || math.Abs(*g.Pricing.CacheRead-0.135) > 1e-9 {
		t.Errorf("cache_read = %v, want 0.135 (the dearest cached read)", g.Pricing.CacheRead)
	}
	if math.Abs(g.MinInput-0.1875) > 1e-9 || math.Abs(g.MaxInput-1.35) > 1e-9 {
		t.Errorf("spread = %v..%v, want 0.1875..1.35", g.MinInput, g.MaxInput)
	}
	if len(g.Cards) != 6 || math.Abs(g.Cards[1].Input-0.1875) > 1e-9 || math.Abs(g.Cards[1].Output-0.9375) > 1e-9 {
		t.Errorf("cards = %+v, want one per endpoint, the second at 0.1875/0.9375", g.Cards)
	}
	// Smallest window wins: routing to a shorter endpoint would reject a request
	// the node already sized and sold.
	if g.MinContext != 524288 {
		t.Errorf("min context = %d, want the smallest endpoint's 524288", g.MinContext)
	}
}

// TestWorstCase_CacheReadOnlyFromPublishingEndpoints guards the subtle half of
// the aggregation. An endpoint with no cache-read rate doesn't cache, so it
// reports cached_tokens: 0 and the rate never applies there. Folding it in as
// "full input rate" would drag cache_read_rate up to input_rate, which config
// resolution treats as NO DISCOUNT — silently deleting it on every model with a
// mixed fleet.
func TestWorstCase_CacheReadOnlyFromPublishingEndpoints(t *testing.T) {
	body := `{"data":{"endpoints":[
	 {"pricing":{"prompt":"0.0000004","completion":"0.0000016","input_cache_read":"0.0000001"}},
	 {"pricing":{"prompt":"0.00000044","completion":"0.00000176","input_cache_read":null}}
	]}}`
	g, ok := worstCase(endpointsOf(t, body))
	if !ok {
		t.Fatal("!ok")
	}
	if math.Abs(g.Pricing.Input-0.44) > 1e-9 {
		t.Errorf("input = %v, want 0.44", g.Pricing.Input)
	}
	if g.Pricing.CacheRead == nil || math.Abs(*g.Pricing.CacheRead-0.1) > 1e-9 {
		t.Fatalf("cache_read = %v, want 0.1 — the null endpoint must not erase the discount", g.Pricing.CacheRead)
	}
	if *g.Pricing.CacheRead >= g.Pricing.Input {
		t.Error("a cache-read rate at or above input is no discount at all")
	}
}

// TestWorstCase_NoCacheReadAnywhere: when nothing publishes one, CacheRead stays
// nil — the same "no discount declared" shape the catalog path produces.
func TestWorstCase_NoCacheReadAnywhere(t *testing.T) {
	body := `{"data":{"endpoints":[{"pricing":{"prompt":"0.000001","completion":"0.000002"}}]}}`
	g, ok := worstCase(endpointsOf(t, body))
	if !ok || g.Pricing.CacheRead != nil {
		t.Errorf("cache_read = %v, want nil", g.Pricing.CacheRead)
	}
}

// TestWorstCase_DropsNonDiscountCacheRead: a cache-read rate at or above input
// is rejected by the node's config validator, so it must never be emitted.
func TestWorstCase_DropsNonDiscountCacheRead(t *testing.T) {
	body := `{"data":{"endpoints":[{"pricing":{"prompt":"0.000001","completion":"0.000002","input_cache_read":"0.000001"}}]}}`
	g, ok := worstCase(endpointsOf(t, body))
	if !ok {
		t.Fatal("!ok")
	}
	if g.Pricing.CacheRead != nil {
		t.Errorf("cache_read = %v, want nil: equal to input is not a discount", *g.Pricing.CacheRead)
	}
}

// TestWorstCase_UnusableEndpointsAreSkipped: an endpoint we can't read a rate
// from contributes nothing rather than understating the worst case, and a
// payload of nothing but those reports failure so the caller keeps the catalog.
func TestWorstCase_UnusableEndpointsAreSkipped(t *testing.T) {
	body := `{"data":{"endpoints":[
	 {"pricing":{"prompt":null,"completion":"0.00009"}},
	 {"pricing":{"prompt":"0.000001","completion":"0.000002"}}
	]}}`
	g, ok := worstCase(endpointsOf(t, body))
	if !ok || g.Endpoints != 1 || math.Abs(g.Pricing.Input-1.0) > 1e-9 {
		t.Errorf("got %+v, want a single usable endpoint at 1.0", g)
	}
	if _, ok := worstCase(endpointsOf(t, `{"data":{"endpoints":[{"pricing":{"prompt":null}}]}}`)); ok {
		t.Error("an all-unusable payload must report failure, not a zero rate card")
	}
	if _, ok := worstCase(nil); ok {
		t.Error("no endpoints must report failure")
	}
}

// TestWorstCase_CardsPairEachEndpointsRates: each card is one endpoint's own
// pair, never the cheapest input beside another endpoint's cheapest output, and
// an endpoint with no usable input rate has no card.
func TestWorstCase_CardsPairEachEndpointsRates(t *testing.T) {
	body := `{"data":{"endpoints":[
	 {"pricing":{"prompt":"0.000001","completion":"0.00001"}},
	 {"pricing":{"prompt":"0.000003","completion":"0.000002"}},
	 {"pricing":{"prompt":null,"completion":"0.0000001"}},
	 {"pricing":{"prompt":"0.000002","completion":null}}
	]}}`
	g, _ := worstCase(endpointsOf(t, body))
	want := []EndpointRate{{Input: 1, Output: 10}, {Input: 3, Output: 2}, {Input: 2, Output: 0}}
	if len(g.Cards) != len(want) {
		t.Fatalf("cards = %+v, want %+v", g.Cards, want)
	}
	for i, c := range g.Cards {
		if math.Abs(c.Input-want[i].Input) > 1e-9 || math.Abs(c.Output-want[i].Output) > 1e-9 {
			t.Errorf("card %d = %+v, want %+v", i, c, want[i])
		}
	}
}

// zdrListing is the shape of OpenRouter's /endpoints/zdr, trimmed: a flat list
// of endpoints, each naming its model.
const zdrListing = `{"data":[
 {"model_id":"deepseek/deepseek-chat","tag":"deepinfra/fp4","pricing":{"prompt":"0.00000032","completion":"0.00000089"}},
 {"model_id":"deepseek/deepseek-chat","tag":"deepinfra/fp4/flex","pricing":{"prompt":"0.000000256","completion":"0.000000712"}},
 {"model_id":"other/model","tag":"x","pricing":{"prompt":"0.000001","completion":"0.000002"}}
]}`

func zdrServer(t *testing.T, status int, body string) (*httptest.Server, *[]string) {
	t.Helper()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.Header.Get("Authorization") != "" {
			t.Error("the public ZDR listing was fetched with credentials")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &paths
}

func TestOpenRouterZDRRates_GroupsByModel(t *testing.T) {
	srv, paths := zdrServer(t, http.StatusOK, zdrListing)
	got, err := OpenRouterZDRRates(context.Background(), nil, srv.URL+"/api/v1/")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/api/v1/endpoints/zdr"}; !slices.Equal(*paths, want) {
		t.Errorf("fetched %v, want %v", *paths, want)
	}
	ds := got["deepseek/deepseek-chat"]
	if len(ds.Cards) != 2 || math.Abs(ds.MinInput-0.256) > 1e-9 || math.Abs(ds.MaxInput-0.32) > 1e-9 {
		t.Errorf("deepseek = %+v, want its two ZDR endpoints", ds)
	}
	if len(got["other/model"].Cards) != 1 || len(got) != 2 {
		t.Errorf("got %+v, want two models", got)
	}
}

// A card carries its tier, status and prompt-size overrides. A time-window
// override is ignored, and an override that omits a rate keeps the base one.
func TestOpenRouterZDRRates_CardFields(t *testing.T) {
	srv, _ := zdrServer(t, http.StatusOK, `{"data":[
	 {"model_id":"x-ai/grok-4.7","status":-2,"service_tier":"priority","pricing":{"prompt":"0.000002","completion":"0.000006","overrides":[
	  {"min_prompt_tokens":200000,"prompt":"0.000004","completion":"0.000012"},
	  {"min_prompt_tokens":500000,"prompt":"0.000005"},
	  {"utc_start":"02:00","utc_end":"06:00","prompt":"0.000001","completion":"0.000003"}]}}]}`)
	got, err := OpenRouterZDRRates(context.Background(), nil, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cards := got["x-ai/grok-4.7"].Cards
	if len(cards) != 1 {
		t.Fatalf("cards = %+v", cards)
	}
	c := cards[0]
	want := []TierRate{{MinPromptTokens: 200000, Input: 4, Output: 12}, {MinPromptTokens: 500000, Input: 5, Output: 6}}
	if c.Tier != "priority" || c.Status != -2 || len(c.Above) != len(want) {
		t.Fatalf("card = %+v", c)
	}
	for i, a := range c.Above {
		if a.MinPromptTokens != want[i].MinPromptTokens || math.Abs(a.Input-want[i].Input) > 1e-9 || math.Abs(a.Output-want[i].Output) > 1e-9 {
			t.Errorf("override %d = %+v, want %+v", i, a, want[i])
		}
	}
}

// A listing that says it continues elsewhere may cut a model's endpoints short.
func TestOpenRouterZDRRates_PaginatedIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", `<https://openrouter.ai/api/v1/endpoints/zdr?page=2>; rel="next"`)
		_, _ = w.Write([]byte(zdrListing))
	}))
	defer srv.Close()
	if got, err := OpenRouterZDRRates(context.Background(), nil, srv.URL); err == nil {
		t.Errorf("got %+v, nil error; want an error for a paginated listing", got)
	}
}

// Incomplete is not absent: a listing that can't be read, or reads empty,
// is an error rather than a map in which every model is missing.
func TestOpenRouterZDRRates_UnreadableIsAnError(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"server error": {http.StatusInternalServerError, `{}`},
		"not json":     {http.StatusOK, `<html>`},
		"empty":        {http.StatusOK, `{"data":[]}`},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := zdrServer(t, tc.status, tc.body)
			if got, err := OpenRouterZDRRates(context.Background(), nil, srv.URL); err == nil {
				t.Errorf("got %+v, nil error; want an error", got)
			}
		})
	}
}

// TestWorstCase_ZeroContextLengthIgnored: an endpoint reporting no window must
// not pin MinContext to zero, which would erase the model's context entirely.
func TestWorstCase_ZeroContextLengthIgnored(t *testing.T) {
	// The zero-window endpoint is listed SECOND on purpose. Listed first it
	// lands while MinContext is still 0, where the assignment is a no-op — so
	// the guard could be deleted without the assertion noticing.
	body := `{"data":{"endpoints":[
	 {"context_length":524288,"pricing":{"prompt":"0.000001","completion":"0.000002"}},
	 {"context_length":0,"pricing":{"prompt":"0.000001","completion":"0.000002"}}
	]}}`
	g, _ := worstCase(endpointsOf(t, body))
	if g.MinContext != 524288 {
		t.Errorf("MinContext = %d, want the smallest NON-ZERO window", g.MinContext)
	}
}

// TestWithCatalogLongContext_ScalesWithTheBase pins the merge: an unscaled
// catalog tier beside a 3.6x worst-case base would be a "surcharge" below the
// base rate, which config validation rejects.
func TestWithCatalogLongContext_ScalesWithTheBase(t *testing.T) {
	cr := 0.0375
	catalog := &Pricing{
		Input: 0.375, Output: 1.875, CacheRead: &cr,
		LongContext: &LongContextPricing{ThresholdTokens: 200000, Input: 0.75, Output: 3.75},
	}
	g := GatewayRates{Pricing: Pricing{Input: 1.35, Output: 6.75}}.WithCatalogLongContext(catalog)

	if g.Pricing.LongContext == nil {
		t.Fatal("the catalog tier was dropped; 48 catalog models declare one")
	}
	// factor = 1.35 / 0.375 = 3.6
	if want := 0.75 * 3.6; math.Abs(g.Pricing.LongContext.Input-want) > 1e-9 {
		t.Errorf("tier input = %v, want %v", g.Pricing.LongContext.Input, want)
	}
	// OUTPUT scales too. Left unscaled it lands BELOW the scaled base output,
	// and config.validateLongContextPricing rejects a high tier under the base
	// — so the wizard would emit a file the daemon refuses to load.
	if want := 3.75 * 3.6; math.Abs(g.Pricing.LongContext.Output-want) > 1e-9 {
		t.Errorf("tier output = %v, want %v", g.Pricing.LongContext.Output, want)
	}
	if g.Pricing.LongContext.Output < g.Pricing.Output {
		t.Errorf("tier output %v is below the base %v — config validation rejects that",
			g.Pricing.LongContext.Output, g.Pricing.Output)
	}
	if g.Pricing.LongContext.ThresholdTokens != 200000 {
		t.Errorf("threshold = %d, want the catalog's 200000", g.Pricing.LongContext.ThresholdTokens)
	}
	// Left nil on purpose: config carries the base discount forward scaled by
	// the input step-up, so restating it here would let the two drift.
	if g.Pricing.LongContext.CacheRead != nil {
		t.Error("tier cache_read should be left to config's carry-forward rule")
	}
}

func TestWithCatalogLongContext_NoTierNoChange(t *testing.T) {
	g := GatewayRates{Pricing: Pricing{Input: 1.35}}
	if got := g.WithCatalogLongContext(nil); got.Pricing.LongContext != nil {
		t.Error("a nil catalog must not invent a tier")
	}
	if got := g.WithCatalogLongContext(&Pricing{Input: 0.375}); got.Pricing.LongContext != nil {
		t.Error("a catalog with no tier must not invent one")
	}
	// A non-positive base is not a usable divisor. The gateway base is BELOW the
	// tier here on purpose: with a base above it, the "tier must not fall below
	// base" guard drops the tier anyway and would mask a broken check.
	tier := &LongContextPricing{ThresholdTokens: 200000, Input: 0.75, Output: 3.75}
	low := GatewayRates{Pricing: Pricing{Input: 0.5}}
	for _, base := range []float64{0, -0.375} {
		got := low.WithCatalogLongContext(&Pricing{Input: base, LongContext: tier})
		if got.Pricing.LongContext != nil {
			t.Errorf("catalog input %v produced tier %+v, want none", base, got.Pricing.LongContext)
		}
	}
	for _, gwBase := range []float64{0, -1} {
		gr := GatewayRates{Pricing: Pricing{Input: gwBase}}
		if got := gr.WithCatalogLongContext(&Pricing{Input: 0.375, LongContext: tier}); got.Pricing.LongContext != nil {
			t.Errorf("gateway input %v produced tier %+v, want none", gwBase, got.Pricing.LongContext)
		}
	}
}

// TestWithCatalogLongContext_DropsATierBelowTheBase: a "surcharge" cheaper than
// the base rate is not a surcharge, and the node's config validator rejects it.
func TestWithCatalogLongContext_DropsATierBelowTheBase(t *testing.T) {
	catalog := &Pricing{Input: 1.0, LongContext: &LongContextPricing{
		ThresholdTokens: 200000, Input: 0.5, Output: 1.0}}
	g := GatewayRates{Pricing: Pricing{Input: 2.0}}.WithCatalogLongContext(catalog)
	if g.Pricing.LongContext != nil {
		t.Errorf("tier = %+v, want dropped: it is below the base %v",
			g.Pricing.LongContext, g.Pricing.Input)
	}
}

// TestApplyGatewayRates_AppliesLongContext routes a catalog tier THROUGH the
// apply step. WithCatalogLongContext being unit-tested says nothing about
// whether anything calls it — arity is not identity.
func TestApplyGatewayRates_AppliesLongContext(t *testing.T) {
	rep := &Report{Models: []Model{{ID: "m", UpstreamCost: &Pricing{
		Input: 0.375, Output: 1.875,
		LongContext: &LongContextPricing{ThresholdTokens: 200000, Input: 0.75, Output: 3.75},
	}}}}
	ApplyGatewayRates(rep, map[string]GatewayRates{"m": {Pricing: Pricing{Input: 1.35, Output: 6.75}}})

	lc := rep.Models[0].UpstreamCost.LongContext
	if lc == nil {
		t.Fatal("the catalog tier never reached the applied pricing")
	}
	if want := 0.75 * 3.6; math.Abs(lc.Input-want) > 1e-9 {
		t.Errorf("tier input = %v, want %v (scaled by the base's 3.6x step-up)", lc.Input, want)
	}
}

// TestApplyGatewayRates_NeverRaisesContext: the gateway's word is grounds for
// serving LESS than the catalog claimed, never more — raising it would sell a
// reserve the routed endpoint can't honor. The lowering direction is covered
// end-to-end by the wizard test in internal/cli.
func TestApplyGatewayRates_NeverRaisesContext(t *testing.T) {
	rep := &Report{Models: []Model{{ID: "m", ContextWindow: 128000}}}
	ApplyGatewayRates(rep, map[string]GatewayRates{"m": {
		Pricing: Pricing{Input: 1}, MinContext: 1048576,
	}})
	if got := rep.Models[0].ContextWindow; got != 128000 {
		t.Errorf("context = %d, want the smaller 128000 kept", got)
	}
}

// TestIsOpenRouter guards the single gate that turns gateway pricing on. With
// it stuck false the wizard silently reverts to catalog list prices — exactly
// the revenue leak this feature exists to close, and nothing else would fail.
func TestIsOpenRouter(t *testing.T) {
	for base, want := range map[string]bool{
		"https://openrouter.ai/api/v1": true,
		"https://OpenRouter.AI/api/v1": true,
		"https://api.openai.com/v1":    false,
		"http://127.0.0.1:11435/v1":    false,
		"":                             false,
		// The match is on the HOST, not the bare word.
		"https://openrouter-proxy.internal/v1":      false,
		"https://openrouter.ai.attacker.example/v1": false,
		"https://attacker.example/openrouter.ai/v1": false,
		"https://eu.openrouter.ai/api/v1":           true,
	} {
		if got := IsOpenRouter(base); got != want {
			t.Errorf("IsOpenRouter(%q) = %v, want %v", base, got, want)
		}
	}
}

// classifyHost labels a vendor in the wizard and in doctor's evidence, so a
// lookalike must stay unidentified there too, or doctor tells an operator
// their attacker-controlled upstream is xAI.
func TestClassifyHost(t *testing.T) {
	for host, want := range map[string]Runtime{
		"api.x.ai":                                   RuntimeGateway,
		"API.OpenAI.com":                             RuntimeOpenAI,
		"us-central1-aiplatform.googleapis.com":      RuntimeVertexAI,
		"aiplatform.googleapis.com":                  RuntimeVertexAI,
		"api.x.ai.attacker.example":                  "",
		"notapi.x.ai":                                "",
		"aiplatform.googleapis.com.attacker.example": "",
		"us-central1-aiplatform.googleapis.com.attacker.example": "",
		"generativelanguage.example":                             "",
	} {
		got, _, ok := classifyHost(host)
		if got != want || ok != (want != "") {
			t.Errorf("classifyHost(%q) = (%q, %v), want %q", host, got, ok, want)
		}
	}
}

type notFoundTransport struct{}

func (notFoundTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")),
		Header: http.Header{}, Request: r}, nil
}

// classifyHost's unit test cannot see how identify uses it. Every runtime
// endpoint 404s here, so the hostname branch is the only one that can answer,
// and url.Hostname() does not lowercase, so the upper-case regional host also
// pins classifyHost's own case folding.
func TestIdentify_ClassifiesByHost(t *testing.T) {
	target := Target{HTTP: &http.Client{Transport: notFoundTransport{}}}
	models := []byte(`{"object":"list","data":[{"id":"m","object":"model"}]}`)

	rep := &Report{}
	fp := identify(context.Background(), target, "https://api.x.ai/v1", models, rep)
	if fp.Runtime != RuntimeGateway || fp.Version != "xAI" {
		t.Errorf("api.x.ai: runtime %q version %q, want gateway/xAI", fp.Runtime, fp.Version)
	}
	var hosts []string
	for _, e := range rep.Evidence {
		if e.Signal == "known_host" {
			hosts = append(hosts, e.Detail)
		}
	}
	if len(hosts) != 1 || hosts[0] != "xAI" {
		t.Errorf("known_host evidence = %v, want exactly [xAI]", hosts)
	}

	rep = &Report{}
	fp = identify(context.Background(), target, "https://US-CENTRAL1-AIPLATFORM.googleapis.com/v1/projects/p/locations/l/endpoints/openapi", models, rep)
	if fp.Runtime != RuntimeVertexAI {
		t.Errorf("regional Vertex: runtime %q, want %q", fp.Runtime, RuntimeVertexAI)
	}
	for _, e := range rep.Evidence {
		if e.Signal == "known_host" {
			t.Errorf("Vertex recorded known_host evidence %+v", e)
		}
	}

	rep = &Report{}
	if fp = identify(context.Background(), target, "https://api.x.ai.attacker.example/v1", models, rep); fp.Version != "" {
		t.Errorf("lookalike labelled %q", fp.Version)
	}
}

// TestOpenRouterEndpointsPath: the model id is two path segments and must stay
// that way — escaping the whole id would encode the slash and 404, which fails
// open to catalog prices.
func TestOpenRouterEndpointsPath(t *testing.T) {
	if got, want := openRouterEndpointsPath("google/gemini-3.7-flash"),
		"/models/google/gemini-3.7-flash/endpoints"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := openRouterEndpointsPath("vendor/model name"); got != "/models/vendor/model%20name/endpoints" {
		t.Errorf("a space must be escaped within the segment, got %q", got)
	}
}

// TestOpenRouterWorstCasePricing_RoundTrip drives a real /endpoints payload
// through the fetch into a rate card. Without it the fetch that joins worstCase
// to ApplyGatewayRates is never executed: both ends are unit-tested and the
// wire between them could be deleted whole.
//
// It also covers the auth header and the trailing-slash base, because both fail
// the same silent way — a 401 or a doubled-slash 404 leaves every model on its
// catalog price with nothing logged.
func TestOpenRouterWorstCasePricing_RoundTrip(t *testing.T) {
	var gotPaths []string
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		// A non-2xx carrying a decodable body: an empty error body would be
		// rejected by the JSON decode instead, masking a missing status check.
		if strings.HasSuffix(r.URL.Path, "/missing/endpoints") {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_, _ = w.Write([]byte(gemini37FlashEndpoints))
	}))
	defer srv.Close()

	// Trailing slash: `base_url: https://openrouter.ai/api/v1/` is an ordinary
	// way to write it, and a doubled slash 404s every model.
	rates := OpenRouterWorstCasePricing(context.Background(),
		Target{BaseURL: srv.URL + "/", APIKey: "sk-or-test"},
		[]string{"google/gemini-3.7-flash", "vendor/missing"})

	if len(gotPaths) != 2 || gotPaths[0] != "/models/google/gemini-3.7-flash/endpoints" {
		t.Fatalf("requested %v, want /models/google/gemini-3.7-flash/endpoints first", gotPaths)
	}
	if gotAuth != "Bearer sk-or-test" {
		t.Errorf("Authorization = %q, want the configured key forwarded", gotAuth)
	}
	g, ok := rates["google/gemini-3.7-flash"]
	if !ok {
		t.Fatal("no rates decoded from a well-formed payload")
	}
	if math.Abs(g.Pricing.Input-1.35) > 1e-9 || g.Endpoints != 6 {
		t.Errorf("got %+v, want the worst of 6 endpoints at 1.35", g.Pricing)
	}
	// A non-2xx id is simply absent, so the caller keeps its catalog price.
	if _, ok := rates["vendor/missing"]; ok {
		t.Error("a non-2xx must be rejected on STATUS, not on an undecodable body")
	}
}
