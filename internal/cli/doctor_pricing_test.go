/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
)

// rowModels is the model ids a row names, from either detail shape: "id: …"
// entries joined by "; ", or bare ids joined by ", ".
func rowModels(c check) []string {
	var ids []string
	for _, entry := range strings.Split(c.Detail, "; ") {
		if id, _, ok := strings.Cut(entry, ": "); ok {
			ids = append(ids, id)
			continue
		}
		ids = append(ids, strings.Split(entry, ", ")...)
	}
	return ids
}

const (
	cheapestRow  = "rates cover OpenRouter's cheapest endpoint"
	dearestRow   = "rates cover OpenRouter's dearest endpoint"
	uncheckedRow = "OpenRouter publishes a price for every model"
)

func rates(in, out float64) config.ResolvedPricing {
	return config.ResolvedPricing{InputRate: in, OutputRate: out}
}

// crossed is two endpoints whose cheapest input and cheapest output come from
// different endpoints: A is $1 in / $10 out, B is $3 in / $2 out.
func crossed() probe.GatewayRates {
	return probe.GatewayRates{Cards: []probe.EndpointRate{{Input: 1, Output: 10}, {Input: 3, Output: 2}}}
}

func TestReportUpstreamPricing_Verdicts(t *testing.T) {
	priced := map[string]config.ResolvedPricing{
		// Clears the cheapest input and the cheapest output, and loses on both
		// endpoints all the same.
		"under-both":  rates(1, 2),
		"covers-a":    rates(1, 10),
		"covers-b":    rates(3, 2),
		"covers-all":  rates(3, 10),
		"m:floor":     rates(1, 10),
		"under-all":   rates(0.5, 1),
		"unreadable":  rates(9, 9),
		"no-cards":    rates(9, 9),
		"at-the-edge": rates(3-4e-5, 10-4e-5),
	}
	got := map[string]probe.GatewayRates{"no-cards": {}}
	for id := range priced {
		if id != "unreadable" && id != "no-cards" {
			got[id] = crossed()
		}
	}
	rep := &doctorReport{}
	reportUpstreamPricing(rep, priced, got, false, "why")

	for _, tc := range []struct {
		row  string
		want []string
	}{
		{cheapestRow, []string{"under-all", "under-both"}},
		// A :floor model only ever reaches the cheapest endpoint, which it covers.
		{dearestRow, []string{"covers-a", "covers-b"}},
		{uncheckedRow, []string{"no-cards", "unreadable"}},
	} {
		c, ok := backendRow(t, rep, tc.row)
		if !ok {
			t.Fatalf("no %q row; rows: %+v", tc.row, rep.at(secBackend).Checks)
		}
		if c.Status != statusWarn {
			t.Errorf("%q status = %s, want warn", tc.row, c.Status)
		}
		if got := rowModels(c); !slices.Equal(got, tc.want) {
			t.Errorf("%q names %v, want %v (detail %q)", tc.row, got, tc.want, c.Detail)
		}
	}
	if c, _ := backendRow(t, rep, uncheckedRow); c.Hint != "why" {
		t.Errorf("unchecked hint = %q, want the caller's reason", c.Hint)
	}
}

// init writes rates rounded to four places, so a rate it derived at zero margin
// can sit up to half a unit in the last place below the endpoint's price.
func TestReportUpstreamPricing_InitRoundingIsNotAShortfall(t *testing.T) {
	card := probe.GatewayRates{Cards: []probe.EndpointRate{{Input: 0.02344, Output: 0.08}}}
	for _, tc := range []struct {
		in        float64
		wantBelow bool
	}{
		{0.0234, false}, // init's round4(0.02344)
		{0.0233, true},
	} {
		rep := &doctorReport{}
		reportUpstreamPricing(rep, map[string]config.ResolvedPricing{"m": rates(tc.in, 0.08)}, map[string]probe.GatewayRates{"m": card}, false, "")
		c, _ := backendRow(t, rep, cheapestRow)
		if below := c.Status == statusWarn; below != tc.wantBelow {
			t.Errorf("input %v: below = %v, want %v", tc.in, below, tc.wantBelow)
		}
	}
}

func TestReportUpstreamPricing_Detail(t *testing.T) {
	rep := &doctorReport{}
	reportUpstreamPricing(rep, map[string]config.ResolvedPricing{"m": rates(1, 2)}, map[string]probe.GatewayRates{"m": crossed()}, true, "")
	c, _ := backendRow(t, rep, cheapestRow)
	if want := "m: input $1, output $2 cover 0 of 2 endpoints (input $1–$3, output $2–$10)"; c.Detail != want {
		t.Errorf("detail = %q, want %q", c.Detail, want)
	}
	if !strings.Contains(c.Hint, "zero-data-retention endpoint") {
		t.Errorf("hint %q does not say only ZDR endpoints were compared", c.Hint)
	}
}

func TestReportUpstreamPricing_CoveredIsOK(t *testing.T) {
	rep := &doctorReport{}
	reportUpstreamPricing(rep, map[string]config.ResolvedPricing{"m": rates(3, 10)}, map[string]probe.GatewayRates{"m": crossed()}, false, "")
	c, ok := backendRow(t, rep, cheapestRow)
	if !ok || c.Status != statusOK {
		t.Errorf("cheapest row = %+v, want ok", c)
	}
	for _, label := range []string{dearestRow, uncheckedRow} {
		if _, ok := backendRow(t, rep, label); ok {
			t.Errorf("unexpected %q row", label)
		}
	}
}

// Nothing read means nothing judged: no verdict row claims the rates are fine.
func TestReportUpstreamPricing_NothingReadJudgesNothing(t *testing.T) {
	rep := &doctorReport{}
	reportUpstreamPricing(rep, map[string]config.ResolvedPricing{"m": rates(3, 6)}, nil, false, "")
	if _, ok := backendRow(t, rep, cheapestRow); ok {
		t.Error("a cheapest-endpoint verdict with no price read")
	}
	if c, ok := backendRow(t, rep, uncheckedRow); !ok || c.Status != statusWarn {
		t.Errorf("unchecked row = %+v, want warn", c)
	}
}

func f64(v float64) *float64 { return &v }

func pricedModel(in, out float64) config.ModelConfig {
	return config.ModelConfig{Pricing: &config.ModelPricing{InputRate: f64(in), OutputRate: f64(out)}}
}

// With the ZDR pin released, prices come from each model's /endpoints: one
// GET per priced text model in --models, a routing variant priced off its base
// model, and nothing for a free model, an image model or one outside --models.
func TestCheckUpstreamPricing_PerModelEndpointsWithoutThePin(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.URL.Path != "/models/deepseek/deepseek-v4-pro/endpoints" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"endpoints":[
		 {"pricing":{"prompt":"0.0000006","completion":"0.0000022"}},
		 {"pricing":{"prompt":"0.0000008","completion":"0.000003"}}]}}`))
	}))
	defer srv.Close()

	cfg := &config.Config{}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
	cfg.LLM.AllowUpstreamRetention = true
	cfg.Zs.Models = map[string]config.ModelConfig{
		"deepseek/deepseek-v4-pro":       pricedModel(0.5, 2),
		"deepseek/deepseek-v4-pro:nitro": pricedModel(0.5, 2),
		"deepseek/deepseek-v4-pro:batch": pricedModel(0.5, 2),
		"not/asked-about":                pricedModel(0.5, 2),
		"free/model":                     pricedModel(0, 0),
		"pic":                            {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
	}
	rep := &doctorReport{}
	checkUpstreamPricing(context.Background(), rep, cfg, srv.URL,
		[]string{"deepseek/deepseek-v4-pro", "deepseek/deepseek-v4-pro:nitro", "deepseek/deepseek-v4-pro:batch", "free/model", "pic"}, nil)

	sort.Strings(paths)
	if want := []string{"/models/deepseek/deepseek-v4-pro/endpoints", "/models/deepseek/deepseek-v4-pro:batch/endpoints"}; !slices.Equal(paths, want) {
		t.Errorf("fetched %v, want %v", paths, want)
	}
	// :batch is its own model, which this server doesn't know.
	if c, ok := backendRow(t, rep, uncheckedRow); !ok || c.Detail != "deepseek/deepseek-v4-pro:batch" || !strings.Contains(c.Hint, "endpoint list could not be read") {
		t.Errorf("unchecked row = %+v, want the :batch model, unread", c)
	}
	c, ok := backendRow(t, rep, cheapestRow)
	if !ok || c.Status != statusWarn {
		t.Fatalf("cheapest row = %+v, want warn", c)
	}
	if got, want := rowModels(c), []string{"deepseek/deepseek-v4-pro", "deepseek/deepseek-v4-pro:nitro"}; !slices.Equal(got, want) {
		t.Errorf("cheapest row names %v, want %v", got, want)
	}
}

// zdrListingFor is a ZDR listing for deepseek/deepseek-chat with two standard
// endpoints a default request reaches ($0.30/$0.80 and $0.32/$0.89), and three
// cheaper or dearer ones it can't: a flex endpoint, a priority one, and a
// standard one that is down.
const zdrListingFor = `{"data":[
 {"model_id":"deepseek/deepseek-chat","tag":"deepinfra/fp4","status":0,"service_tier":null,"pricing":{"prompt":"0.00000032","completion":"0.00000089"}},
 {"model_id":"deepseek/deepseek-chat","tag":"novita","status":0,"pricing":{"prompt":"0.0000003","completion":"0.0000008"}},
 {"model_id":"deepseek/deepseek-chat","tag":"deepinfra/fp4/flex","status":0,"service_tier":"flex","pricing":{"prompt":"0.000000256","completion":"0.000000712"}},
 {"model_id":"deepseek/deepseek-chat","tag":"deepinfra/turbo","status":0,"service_tier":"priority","pricing":{"prompt":"0.0000005","completion":"0.0000015"}},
 {"model_id":"deepseek/deepseek-chat","tag":"gmicloud","status":-2,"service_tier":null,"pricing":{"prompt":"0.0000001","completion":"0.0000002"}}
]}`

func openRouterPinnedCfg(in, out float64) *config.Config {
	cfg := &config.Config{}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
	cfg.Zs.Models = map[string]config.ModelConfig{"deepseek/deepseek-chat": pricedModel(in, out)}
	return cfg
}

// The check runs from the backend section on an OpenRouter backend, and under
// the ZDR pin it prices from the ZDR listing alone. Driven through
// checkBackendWith so that the call site, not just the helper, is covered.
func TestCheckBackend_PricesAnOpenRouterNodeFromItsZDREndpoints(t *testing.T) {
	const base = "https://openrouter.ai/api/v1"
	var mu sync.Mutex
	var paths []string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(zdrListingFor))}, nil
	})}
	interrogate := func(context.Context, probe.Target, probe.Options, *slog.Logger) (*probe.Report, error) {
		return &probe.Report{Target: base, ResolvedBase: base, Models: []probe.Model{{ID: "deepseek/deepseek-chat"}}}, nil
	}

	// Below both standard endpoints, above the flex and down ones: a check that
	// counted those would report ok.
	cfg := openRouterPinnedCfg(0.28, 0.75)
	if !cfg.LLM.EnforcesUpstreamPrivacy() {
		t.Fatal("fixture: the ZDR pin is not in force")
	}
	rep := &doctorReport{}
	checkBackendWith(context.Background(), rep, cfg,
		doctorFlags{baseURL: base, offline: true, assumeYes: true},
		probe.ModePassive, nil,
		newPrompter(strings.NewReader(""), io.Discard, false, true),
		client, interrogate)

	c, ok := backendRow(t, rep, cheapestRow)
	if !ok || c.Status != statusWarn || !strings.Contains(c.Detail, "cover 0 of 2 endpoints (input $0.3–$0.32") {
		t.Fatalf("cheapest row = %+v, want a warning over the two standard, serving ZDR endpoints", c)
	}
	if !strings.Contains(c.Hint, "zero-data-retention endpoint") {
		t.Errorf("hint %q does not say only ZDR endpoints were compared", c.Hint)
	}
	for _, p := range paths {
		if p != "/api/v1/endpoints/zdr" {
			t.Errorf("fetched %s; under the pin only the ZDR listing prices the model", p)
		}
	}
}

// An unreadable ZDR listing leaves every model unchecked, with the reason.
func TestCheckUpstreamPricing_UnreadableZDRListing(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	rep := &doctorReport{}
	checkUpstreamPricing(context.Background(), rep, openRouterPinnedCfg(0.2, 0.5), "https://openrouter.ai/api/v1",
		[]string{"deepseek/deepseek-chat"}, client)
	if _, ok := backendRow(t, rep, cheapestRow); ok {
		t.Error("a verdict from a listing that was not read")
	}
	c, ok := backendRow(t, rep, uncheckedRow)
	if !ok || !strings.Contains(c.Hint, "HTTP 503") {
		t.Errorf("unchecked row = %+v, want the listing's failure", c)
	}
}

// A ZDR listing that was read but names no endpoint for a model leaves it
// unchecked, pointing at the coverage row rather than at a read failure.
func TestCheckUpstreamPricing_ModelAbsentFromTheZDRListing(t *testing.T) {
	cfg := openRouterPinnedCfg(0.28, 0.75)
	cfg.Zs.Models["other/model"] = pricedModel(1, 1)
	rep := &doctorReport{}
	checkUpstreamPricing(context.Background(), rep, cfg, "https://openrouter.ai/api/v1",
		[]string{"deepseek/deepseek-chat", "other/model"}, corpusClient(zdrListingFor))
	c, ok := backendRow(t, rep, uncheckedRow)
	if !ok || c.Detail != "other/model" || !strings.Contains(c.Hint, "lists no zero-data-retention endpoint") {
		t.Errorf("unchecked row = %+v, want other/model, absent from a listing that was read", c)
	}
}

// A backend that isn't OpenRouter gets no price rows and no OpenRouter read.
func TestCheckBackend_NoPriceCheckOffOpenRouter(t *testing.T) {
	const base = "http://127.0.0.1:8000/v1"
	reads := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		reads++
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(zdrListingFor))}, nil
	})}
	interrogate := func(context.Context, probe.Target, probe.Options, *slog.Logger) (*probe.Report, error) {
		return &probe.Report{Target: base, ResolvedBase: base, Models: []probe.Model{{ID: "deepseek/deepseek-chat"}}}, nil
	}
	cfg := openRouterPinnedCfg(0.28, 0.75)
	cfg.LLM.OpenAI.BaseURL = base
	rep := &doctorReport{}
	checkBackendWith(context.Background(), rep, cfg,
		doctorFlags{baseURL: base, offline: true, assumeYes: true},
		probe.ModePassive, nil,
		newPrompter(strings.NewReader(""), io.Discard, false, true),
		client, interrogate)
	for _, label := range []string{cheapestRow, dearestRow, uncheckedRow, unroutableRow} {
		if _, ok := backendRow(t, rep, label); ok {
			t.Errorf("a %q row for a backend that isn't OpenRouter", label)
		}
	}
	if reads != 0 {
		t.Errorf("%d OpenRouter reads for a backend that isn't OpenRouter", reads)
	}
}

const unroutableRow = "OpenRouter has a serving endpoint for every model"

// Which endpoints a request reaches: the standard tier unless the variant asks
// for another, only serving endpoints, and for :floor only the cheapest.
func TestRoutableCards(t *testing.T) {
	cards := []probe.EndpointRate{
		{Input: 2, Output: 2},
		{Input: 3, Output: 3, Tier: "default"},
		{Input: 1, Output: 1, Tier: "flex"},
		{Input: 5, Output: 5, Tier: "priority"},
		{Input: 6, Output: 6, Tier: "fast"},
		{Input: 7, Output: 7, Tier: "ultrafast"},
		{Input: 0.5, Output: 0.5, Status: -2},
		{Input: 0.6, Output: 0.6, Tier: "flex", Status: -5},
	}
	inputs := func(cs []probe.EndpointRate) []float64 {
		var out []float64
		for _, c := range cs {
			out = append(out, c.Input)
		}
		return out
	}
	for _, tc := range []struct {
		id   string
		want []float64
	}{
		{"m", []float64{2, 3}},
		{"m:online", []float64{2, 3}},
		{"m:nitro", []float64{2, 3, 5, 6}},
		// The flex endpoint is cheapest, so a :floor request goes there.
		{"m:floor", []float64{1}},
	} {
		if got := inputs(routableCards(tc.id, cards)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: routable %v, want %v", tc.id, got, tc.want)
		}
	}
	// A :floor request goes to the cheapest on input, then output.
	tie := []probe.EndpointRate{{Input: 1, Output: 3}, {Input: 1, Output: 2}, {Input: 2, Output: 1}}
	if got := routableCards("m:floor", tie); len(got) != 1 || got[0].Output != 2 {
		t.Errorf(":floor picked %+v, want the $1/$2 card", got)
	}
}

func TestOpenRouterPriceID(t *testing.T) {
	for id, want := range map[string]string{
		"a/b":        "a/b",
		"a/b:nitro":  "a/b",
		"a/b:floor":  "a/b",
		"a/b:online": "a/b",
		// Separately priced models in OpenRouter's catalog.
		"a/b:free":  "a/b:free",
		"a/b:batch": "a/b:batch",
	} {
		if got := openRouterPriceID(id); got != want {
			t.Errorf("openRouterPriceID(%q) = %q, want %q", id, got, want)
		}
	}
}

// Every endpoint in a service tier a request can't reach, or down: the model
// is named apart, not judged and not called covered.
func TestReportUpstreamPricing_NoRoutableEndpoint(t *testing.T) {
	rep := &doctorReport{}
	g := probe.GatewayRates{Cards: []probe.EndpointRate{{Input: 1, Output: 1, Tier: "flex"}, {Input: 1, Output: 1, Status: -2}}}
	reportUpstreamPricing(rep, map[string]config.ResolvedPricing{"m": rates(5, 5)}, map[string]probe.GatewayRates{"m": g}, false, "")
	if c, ok := backendRow(t, rep, unroutableRow); !ok || c.Status != statusWarn || c.Detail != "m" {
		t.Errorf("unroutable row = %+v, want m", c)
	}
	if _, ok := backendRow(t, rep, cheapestRow); ok {
		t.Error("a cheapest-endpoint verdict with no endpoint a request reaches")
	}
}

// An endpoint's long-context override is compared at its threshold, against the
// rates the node charges at that prompt size.
func TestReportUpstreamPricing_LongContext(t *testing.T) {
	// $2/$6, and $4/$12 from 200k prompt tokens: grok-4.7's ZDR card.
	g := probe.GatewayRates{Cards: []probe.EndpointRate{{Input: 2, Output: 6, Above: []probe.TierRate{{MinPromptTokens: 200_000, Input: 4, Output: 12}}}}}
	tiered := func(threshold uint64, in, out float64) config.ResolvedPricing {
		p := rates(2.2, 6.6)
		p.LongContextThresholdTokens, p.LongContextInputRate, p.LongContextOutputRate = threshold, in, out
		return p
	}
	for _, tc := range []struct {
		name      string
		p         config.ResolvedPricing
		wantShort bool
	}{
		{"no tier", rates(2.2, 6.6), true},
		{"tier at the endpoint's threshold", tiered(200_000, 4.4, 13.2), false},
		{"tier below it", tiered(100_000, 4.4, 13.2), false},
		// Between 200k and 250k the node charges its base rates.
		{"tier above it", tiered(250_000, 4.4, 13.2), true},
		{"tier too low", tiered(200_000, 3, 13.2), true},
	} {
		rep := &doctorReport{}
		reportUpstreamPricing(rep, map[string]config.ResolvedPricing{"m": tc.p}, map[string]probe.GatewayRates{"m": g}, false, "")
		c, _ := backendRow(t, rep, cheapestRow)
		if short := c.Status == statusWarn; short != tc.wantShort {
			t.Errorf("%s: short = %v, want %v (%+v)", tc.name, short, tc.wantShort, c)
		}
		if tc.wantShort && !strings.HasSuffix(c.Detail, ", short from 200000 prompt tokens") {
			t.Errorf("%s: detail %q does not name the threshold", tc.name, c.Detail)
		}
	}
}

// The dearest row's hint is the one that tells the operator what to raise to.
func TestReportUpstreamPricing_DearestHint(t *testing.T) {
	rep := &doctorReport{}
	reportUpstreamPricing(rep, map[string]config.ResolvedPricing{"m": rates(1, 10)}, map[string]probe.GatewayRates{"m": crossed()}, false, "")
	c, ok := backendRow(t, rep, dearestRow)
	if !ok || !strings.Contains(c.Hint, "Raise the rates to the dearest endpoint's") {
		t.Errorf("dearest row = %+v", c)
	}
	if c, _ := backendRow(t, rep, cheapestRow); !strings.Contains(c.Detail, "against each endpoint a request can reach") {
		t.Errorf("cheapest ok detail %q, want the plain endpoint wording off the ZDR pin", c.Detail)
	}
}
