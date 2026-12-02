/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/TxnLab/zerosignal/go/pricing"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
)

// checkUpstreamPricing compares each model's configured rate with what
// OpenRouter charges for it now, endpoint by endpoint.
//
// A rate is set once, at init, and OpenRouter's prices move after that. Nothing
// at runtime notices a rate that has fallen below the upstream's: the node serves
// each request at a loss, or, when the operator's OpenRouter account caps the
// price it will pay, OpenRouter refuses the request and the payer is charged
// nothing. Either way the operator never sees it, so doctor reads it here.
//
// The configured rate is what the operator receives (the protocol fee is added on
// top for the payer, see applyMargin), so it compares straight against the
// upstream's rate, including the long-context rates an endpoint publishes above
// a prompt size. A cache-read discount the upstream doesn't share costs only
// the discount, and is not compared.
//
// The prices are those of the endpoints a request can reach (routableCards).
// Under the ZDR pin that is OpenRouter's ZDR listing, one public document for
// every model; the per-model /endpoints list also holds endpoints the pin rules
// out, and those are often the cheapest. Neither read costs a token, so it runs
// in every probe mode. `client` is nil in production and a test's transport
// otherwise, the same seam checkZDRCoverage takes.
func checkUpstreamPricing(ctx context.Context, rep *doctorReport, cfg *config.Config, base string, models []string, client *http.Client) {
	priced := pricedTextModels(cfg, models)
	if len(priced) == 0 {
		return
	}
	zdrOnly := cfg.LLM.EnforcesUpstreamPrivacy()
	var byUpstream map[string]probe.GatewayRates
	unreadable := "OpenRouter's endpoint list could not be read for these, so their rates were not compared. A model id OpenRouter doesn't know reads the same way."
	if zdrOnly {
		var err error
		if byUpstream, err = probe.OpenRouterZDRRates(ctx, client, base); err != nil {
			unreadable = "OpenRouter's zero-data-retention endpoint listing could not be read (" + err.Error() + "), so these rates were not compared."
		} else {
			unreadable = "OpenRouter lists no zero-data-retention endpoint for these, so their rates were not compared. The ZDR coverage row says whether the node can serve them at all."
		}
	} else {
		var ids []string
		for id := range priced {
			ids = append(ids, openRouterPriceID(id))
		}
		sort.Strings(ids)
		byUpstream = probe.OpenRouterWorstCasePricing(ctx, probe.Target{BaseURL: base, HTTP: client}, slices.Compact(ids))
	}
	rates := map[string]probe.GatewayRates{}
	for id := range priced {
		if g, ok := byUpstream[openRouterPriceID(id)]; ok {
			rates[id] = g
		}
	}
	reportUpstreamPricing(rep, priced, rates, zdrOnly, unreadable)
}

// openRouterVariant is the routing variant a configured id carries, or "".
func openRouterVariant(id string) string {
	_, variant, _ := strings.Cut(id, ":")
	return variant
}

// openRouterPriceID is the OpenRouter model whose endpoints price a configured
// id. `:nitro`, `:floor` and `:online` are the base model reached by a different
// routing preference, so they price off the base. Every other suffix (`:free`,
// `:batch`, …) is a model of its own in OpenRouter's catalog, with its own
// endpoints and prices, and keeps it.
func openRouterPriceID(id string) string {
	switch openRouterVariant(id) {
	case "nitro", "floor", "online":
		base, _, _ := strings.Cut(id, ":")
		return base
	}
	return id
}

// routableCards is the cards a request for id can be charged at.
//
// A request reaches a service-tier endpoint only when it asks for one
// (OpenRouter's routing docs): `:floor` admits flex endpoints, `:nitro` admits
// priority ones, and the node sends no service_tier. Priority endpoints of
// open-weight models also compete for default traffic; the listing can't tell
// an open-weight model apart, so those are left out, which can miss a
// dearest-endpoint warning but never makes one up. An endpoint that is not
// serving (a negative status) is left out, since a rate that covers only a
// down endpoint covers nothing.
//
// `:floor` sorts by price, so its requests go to the cheapest card; the others
// may go to any.
func routableCards(id string, cards []probe.EndpointRate) []probe.EndpointRate {
	variant := openRouterVariant(id)
	var out []probe.EndpointRate
	for _, c := range cards {
		if c.Status < 0 {
			continue
		}
		switch c.Tier {
		case "", "default", "standard":
		case "flex":
			if variant != "floor" {
				continue
			}
		case "priority", "fast":
			if variant != "nitro" {
				continue
			}
		default:
			continue
		}
		out = append(out, c)
	}
	if variant == "floor" && len(out) > 1 {
		cheapest := slices.MinFunc(out, func(a, b probe.EndpointRate) int {
			if a.Input != b.Input {
				return cmpFloat(a.Input, b.Input)
			}
			return cmpFloat(a.Output, b.Output)
		})
		out = []probe.EndpointRate{cheapest}
	}
	return out
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// pricedTextModels is every text model among `models` with a non-zero rate. A
// free model loses nothing to the upstream's price that checkPricing hasn't
// already flagged, and an unpriced one fails there.
func pricedTextModels(cfg *config.Config, models []string) map[string]config.ResolvedPricing {
	out := map[string]config.ResolvedPricing{}
	for _, id := range declaredTextModelIDs(cfg) {
		if !slices.Contains(models, id) {
			continue
		}
		p, ok := cfg.Zs.ResolveModelPricing(id)
		if !ok || (p.InputRate == 0 && p.OutputRate == 0) {
			continue
		}
		out[id] = p
	}
	return out
}

// rateTolerance is half the last decimal init writes (it rounds rates to four
// places), so a rate init derived from an endpoint's price at zero margin
// never reads as below that price.
const rateTolerance = 5e-5

func ratesCover(in, out, wantIn, wantOut float64) bool {
	return wantIn <= in+rateTolerance && wantOut <= out+rateTolerance
}

// covers reports whether the configured rates pay at least an endpoint's
// prices at every prompt size, and, when they don't only above some prompt
// size, the smallest such size. At an endpoint's threshold the node charges
// its own long-context rates only if its tier starts there or below
// (pricing.IsLongContext); prompts above the threshold cost the node no less,
// so the threshold is the size to compare at.
func covers(p config.ResolvedPricing, c probe.EndpointRate) (ok bool, shortAbove uint64) {
	if !ratesCover(p.InputRate, p.OutputRate, c.Input, c.Output) {
		return false, 0
	}
	for _, t := range c.Above {
		in, out := p.InputRate, p.OutputRate
		if pricing.IsLongContext(t.MinPromptTokens, p.LongContextThresholdTokens) {
			in, out = p.LongContextInputRate, p.LongContextOutputRate
		}
		if !ratesCover(in, out, t.Input, t.Output) {
			return false, t.MinPromptTokens
		}
	}
	return true, 0
}

// reportUpstreamPricing writes the rows for checkUpstreamPricing. A model
// absent from rates could not be priced, which says nothing about its rate, so
// it is named as unchecked rather than judged; `unreadable` says why. One with
// no card a request can reach is named apart.
//
// The verdicts read each endpoint's card whole. A rate can clear the cheapest
// input and the cheapest output while losing on every endpoint, when those two
// minimums come from different endpoints.
func reportUpstreamPricing(rep *doctorReport, priced map[string]config.ResolvedPricing, rates map[string]probe.GatewayRates, zdrOnly bool, unreadable string) {
	var belowCheapest, belowDearest, unchecked, unroutable []string
	for id, p := range priced {
		g, ok := rates[id]
		if !ok || len(g.Cards) == 0 {
			unchecked = append(unchecked, id)
			continue
		}
		cards := routableCards(id, g.Cards)
		if len(cards) == 0 {
			unroutable = append(unroutable, id)
			continue
		}
		covered := 0
		var shortAbove uint64
		for _, c := range cards {
			ok, above := covers(p, c)
			if ok {
				covered++
			} else if above > 0 && (shortAbove == 0 || above < shortAbove) {
				shortAbove = above
			}
		}
		switch {
		case covered == 0:
			belowCheapest = append(belowCheapest, rateShortfall(id, p, cards, covered, shortAbove))
		case covered < len(cards):
			belowDearest = append(belowDearest, rateShortfall(id, p, cards, covered, shortAbove))
		}
	}
	sort.Strings(belowCheapest)
	sort.Strings(belowDearest)
	sort.Strings(unchecked)
	sort.Strings(unroutable)

	endpoints := "endpoint"
	if zdrOnly {
		endpoints = "zero-data-retention endpoint"
	}
	if checked := len(priced) - len(unchecked) - len(unroutable); checked > 0 {
		if len(belowCheapest) > 0 {
			rep.warn(secBackend, "rates cover OpenRouter's cheapest endpoint",
				"no OpenRouter "+endpoints+" a request for the model can reach charges at or below these rates on both input and output (and, past an endpoint's long-context threshold, the node's long-context rates). Requests are billed below the upstream's price and can cost more than they earn. If the OpenRouter account caps the price it pays, OpenRouter refuses them instead and the payer is charged nothing. Raise the rates or drop the model.",
				strings.Join(belowCheapest, "; "))
		} else {
			rep.ok(secBackend, "rates cover OpenRouter's cheapest endpoint",
				fmt.Sprintf("%d models checked against each %s a request can reach", checked, endpoints))
		}
		if len(belowDearest) > 0 {
			rep.warn(secBackend, "rates cover OpenRouter's dearest endpoint",
				"OpenRouter picks an endpoint per request, and a request routed to one whose price is above these rates can cost more than it earns. Raise the rates to the dearest endpoint's to never lose on a request.",
				strings.Join(belowDearest, "; "))
		}
	}
	if len(unchecked) > 0 {
		rep.warn(secBackend, "OpenRouter publishes a price for every model", unreadable, strings.Join(unchecked, ", "))
	}
	if len(unroutable) > 0 {
		rep.warn(secBackend, "OpenRouter has a serving endpoint for every model",
			"every endpoint OpenRouter lists for these is down, or in a service tier a request doesn't reach without asking, so their rates were not compared.",
			strings.Join(unroutable, ", "))
	}
}

// rateShortfall names a model's configured rates beside the span of the
// upstream's, USD per 1M tokens, how many endpoints they cover, and the
// smallest prompt size above which an otherwise-covered endpoint costs more.
func rateShortfall(id string, p config.ResolvedPricing, cards []probe.EndpointRate, covered int, shortAbove uint64) string {
	minIn, maxIn := cards[0].Input, cards[0].Input
	minOut, maxOut := cards[0].Output, cards[0].Output
	for _, c := range cards[1:] {
		minIn, maxIn = min(minIn, c.Input), max(maxIn, c.Input)
		minOut, maxOut = min(minOut, c.Output), max(maxOut, c.Output)
	}
	s := fmt.Sprintf("%s: input $%.4g, output $%.4g cover %d of %d endpoints (input $%.4g–$%.4g, output $%.4g–$%.4g)",
		id, p.InputRate, p.OutputRate, covered, len(cards), minIn, maxIn, minOut, maxOut)
	if shortAbove > 0 {
		s += fmt.Sprintf(", short from %d prompt tokens", shortAbove)
	}
	return s
}
