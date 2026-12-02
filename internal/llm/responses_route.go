/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// ResponsesRouteTimeout bounds the startup Responses-route check, across every
// model it probes. Generous for requests that run NO inference (see
// VerifyResponsesRoute on why the probe body is deliberately incomplete) but not
// so generous that an upstream black hole stalls boot: the passthrough retries
// the statuses IsRetryableStatus accepts (429/502/503/504 — not 500) with
// backoff underneath this.
const ResponsesRouteTimeout = 20 * time.Second

// ErrNoResponsesRoute is the definite verdict: the upstream answered, and its
// answer was that /v1/responses does not exist. Callers treat it as fatal.
var ErrNoResponsesRoute = errors.New("upstream does not implement /v1/responses")

// responsesRouteProbeBody builds an intentionally incomplete Responses request:
// a real model, and NO input. A backend that implements the route parses it and
// rejects it (400/422); one that does not answers 404/405/501 from its router,
// before any body handling. That is the whole distinction this check needs, and
// asking for it this way costs ZERO tokens — unlike UsageProbeGate, which must
// run a real inference and says so because it bills. A boot gate that charged
// the operator on every restart loop would be its own problem.
//
// The model is in the body even though nothing generates, and that is the whole
// reason this is a function rather than a `{}` constant. Operators front
// backends with model-routing gateways (LiteLLM, one-api, Portkey and friends)
// that implement /v1/responses but resolve the upstream FROM `model` and answer
// 404 model-not-found when it is absent. Omitting it would read that 404 as "no
// such route" and refuse to boot a node whose backend is fine — then tell the
// operator to switch on translation, permanently costing them
// previous_response_id and the reasoning knob. The doctor probe carries a model
// for the same reason (internal/probe/endpoints.go).
func responsesRouteProbeBody(model string) []byte {
	body, err := json.Marshal(map[string]string{"model": model})
	if err != nil { // unreachable: a string map always marshals
		return []byte(`{}`)
	}
	return body
}

// VerifyResponsesRoute confirms this node can actually serve /v1/responses, and
// returns ErrNoResponsesRoute when it definitely cannot.
//
// Why it is a hard gate rather than advice: the protocol treats the Responses
// API as present on every node. Nothing in the model catalog advertises it and
// nothing in proto/go/selection filters on it, so a proxy or client routing a
// /v1/responses request has no way to avoid an operator that 404s — the caller
// just fails, with no signal about which operator to retry elsewhere. An
// operator whose backend lacks the route has one correct answer,
// llm.openai.translate_responses_to_chat, and this check is what tells them so
// at boot instead of leaving a fraction of the fleet quietly broken.
//
// Skipped when this provider already emulates the route: a translating provider
// serves it over chat completions by construction, so there is nothing upstream
// to ask.
//
// ONLY 404/405/501 is evidence of absence. A 400 means the route parsed the body
// and disliked it, which is what the deliberately-invalid probe body is FOR and
// counts as a pass. A 5xx, an HTML error page, an auth failure or a transport
// error is evidence about this request and this moment, not about the upstream's
// routing table, so those warn and let the node boot — the same discipline the
// doctor's endpoint probe applies (internal/probe/endpoints.go), and for the
// same reason: a verdict inferred from the wrong evidence is worse than no
// verdict, because here it would refuse to start a node that works.
//
// Boot calls VerifyResponsesRoutes, which runs this once per model.
func VerifyResponsesRoute(ctx context.Context, p Provider, model string, log *slog.Logger) error {
	if p == nil {
		// Image-only and relay-only nodes serve no chat surface at all; both
		// 404 /v1/responses on purpose and neither is misconfigured.
		log.Info("startup /v1/responses check skipped: this node serves no chat provider")
		return nil
	}
	if TranslatesResponses(p) {
		log.Info("startup /v1/responses check skipped: this node emulates the Responses API over chat completions")
		return nil
	}
	if model == "" {
		// Without a model a 404 is ambiguous — a model-routing gateway in front
		// of the backend answers exactly that for an unresolvable model — and
		// this check refuses to fail a node on ambiguous evidence.
		log.Warn("startup /v1/responses check skipped: the backend advertises no model to name in the probe, so a 404 could not be told apart from an unresolved model")
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, ResponsesRouteTimeout)
	defer cancel()

	_, err := p.Response(ctx, responsesRouteProbeBody(model))
	if err == nil {
		// An upstream permissive enough to accept an empty body is not proof of
		// much, but it is certainly not proof of absence.
		log.Info("startup /v1/responses check passed: the route exists")
		return nil
	}

	var uerr *UpstreamError
	if errors.As(err, &uerr) {
		switch uerr.Status {
		case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
			// A model-routing gateway answers 404 for a model it does not
			// serve, too, and translating every model would not fix that one.
			return fmt.Errorf("%w: upstream returned %d for POST /responses — set "+
				"llm.openai.translate_responses_to_chat: true so this node emulates the route over "+
				"chat completions, or point llm at a backend that implements it (`zs-node doctor` "+
				"reports which case you are in). If the backend does not serve %q at all, remove it "+
				"from zs.models instead", ErrNoResponsesRoute, uerr.Status, model)
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			log.Info("startup /v1/responses check passed: the route exists (it rejected the probe body, which is the expected answer)",
				slog.Int("status", uerr.Status))
			return nil
		default:
			// A 5xx or an auth failure is about this request, not the
			// routing table: no verdict, and no reason to refuse.
			log.Warn("startup /v1/responses check was inconclusive; proceeding. If this node's backend has no native Responses route, clients will see 404s — run `zs-node doctor` for a verdict",
				slog.Int("status", uerr.Status))
			return nil
		}
	}

	// Transport error, timeout, cancellation, ZDR refusal — no evidence either
	// way about the routing table.
	log.Warn("startup /v1/responses check was inconclusive; proceeding. If this node's backend has no native Responses route, clients will see 404s — run `zs-node doctor` for a verdict",
		slog.Any("err", err))
	return nil
}

// VerifyResponsesRoutes runs VerifyResponsesRoute once per model, because a
// gateway can serve the route for one model and not another. Tinfoil's
// enclaves each list the paths they expose; on 2026-11-29 llama3-3-70b's list
// left out /v1/responses while every other chat model on the router served
// it, so a check of one model passed a node whose catalog then 404ed in part.
//
// The models share one ResponsesRouteTimeout, so a hung upstream costs one
// budget rather than one per model. Models left when it runs out are not
// checked, which is the answer an inconclusive probe gets: a warning, and boot.
func VerifyResponsesRoutes(ctx context.Context, p Provider, models []string, log *slog.Logger) error {
	if len(models) == 0 || p == nil || TranslatesResponses(p) {
		// One call, so each skip is logged once rather than once per model.
		return VerifyResponsesRoute(ctx, p, "", log)
	}
	ctx, cancel := context.WithTimeout(ctx, ResponsesRouteTimeout)
	defer cancel()
	for i, m := range models {
		if ctx.Err() != nil {
			log.Warn("startup /v1/responses check ran out of time; the remaining models were not checked",
				slog.Any("models", models[i:]))
			return nil
		}
		if err := VerifyResponsesRoute(ctx, p, m, log.With(slog.String("model", m))); err != nil {
			return fmt.Errorf("model %q: %w", m, err)
		}
	}
	return nil
}
