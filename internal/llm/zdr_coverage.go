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
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ErrNoZDREndpoint is the ONE verdict this check treats as fatal: the ZDR
// endpoint corpus was read cleanly and a model the operator declared is not in
// it. OpenRouter publishes no zero-data-retention endpoint for that model at
// all, so every request the node sends for it — which carries a pinned
// `provider.zdr: true` (inject.EnforceUpstreamPrivacy) — has nowhere to route.
//
// Failing the boot rather than serving 404s is the point: the operator's real
// choice is to drop the model or move it to another upstream, and they should
// make it now instead of discovering it per request.
//
// Every OTHER failure here is advisory — see VerifyOpenRouterZDRCoverage.
var ErrNoZDREndpoint = errors.New("OpenRouter publishes no zero-data-retention endpoint for this model, and this node pins ZDR on every request; drop the model or serve it from another upstream")

// ZDRCoverageTimeout bounds the corpus fetch. Far shorter than
// UsageProbeTimeout because this runs no inference — it is one unauthenticated
// GET of a static document — and because exceeding it is not fatal, so a
// generous budget would only delay a boot that is going to proceed anyway.
//
// Exported for the same reason UsageProbeTimeout is: a live test that runs the
// gate on a different budget is testing something the daemon never does.
const ZDRCoverageTimeout = 15 * time.Second

// zdrCorpusURL is OpenRouter's public list of zero-data-retention endpoints.
// PUBLIC and unauthenticated, which is what makes this check cheap enough to
// run at every boot and — more usefully — checkable by anyone: a payer, an
// auditor, or a future protest can read the same document the node did. It is
// deliberately fetched WITHOUT the operator's API key; the key would add
// nothing and would attach an identity to a request that needs none.
const zdrCorpusURL = "https://openrouter.ai/api/v1/endpoints/zdr"

// zdrCorpus is the subset of the corpus this check reads. Everything else in an
// entry (pricing, uptime, quantization, supported_parameters) describes the
// endpoint's service rather than its identity.
type zdrCorpus struct {
	Data []struct {
		ModelID string `json:"model_id"`
	} `json:"data"`
}

// baseModelID strips OpenRouter's variant suffix from a model slug —
// `x-ai/grok-4.6:free`, `:nitro`, `:floor`, `:online` all name the same model
// through a different routing preference, and the corpus is keyed by the base.
// Without this a legitimately-configured variant reads as absent and fails a
// boot that should have succeeded.
//
// Cut at the FIRST colon: the org/name halves never contain one, so anything
// after it is the variant.
func baseModelID(id string) string {
	base, _, _ := strings.Cut(id, ":")
	return strings.TrimSpace(base)
}

// VerifyOpenRouterZDRCoverage confirms that every declared model has at least
// one zero-data-retention endpoint on OpenRouter. It is the boot-time half of
// the node's "ZDR wherever the upstream supports it" rule; the per-request half
// is inject.EnforceUpstreamPrivacy, which pins the constraint on every outbound
// body.
//
// It exists because the per-request half cannot be checked the way the xAI gate
// is. xAI confirms ZDR on every response, so the startup usage probe — one real
// inference — inspects it for free. OpenRouter confirms nothing, and the usage
// probe exercises exactly ONE model, while "does a ZDR endpoint exist for this
// model" is a per-model question. So this reads the public corpus instead: no
// tokens, no credentials, every model covered.
//
// The error it returns is a three-way verdict and the caller must branch on the
// TYPE, not merely on non-nil:
//
//   - nil — every model is covered.
//   - ErrNoZDREndpoint (wrapped, naming the models) — FATAL. A definite
//     absence from a corpus that was read cleanly.
//   - anything else — ADVISORY. The corpus could not be read, or could not be
//     read completely. Warn and proceed: a hiccup fetching a public URL must
//     not take a node down, and the per-request pin still holds regardless of
//     what this learned.
//
// Callers therefore test errors.Is(err, ErrNoZDREndpoint) for the fatal case
// and treat every other error as a warning — that ordering fails OPEN on a
// verdict this function has not learned to produce yet, which is the safe
// direction for a check whose job is already done by the per-request pin.
//
// INCOMPLETE IS NOT ABSENT. An empty list, or one the server says continues
// elsewhere, cannot support "this model is missing" — absence from a view you
// know is partial is not evidence. Both fall to the advisory branch, the same
// rule the weights registry cross-check follows for a truncated HF listing.
func VerifyOpenRouterZDRCoverage(ctx context.Context, client *http.Client, models []string) error {
	if len(models) == 0 {
		return nil
	}
	// Both production callers already wrap ctx with the same budget, so this
	// Timeout is redundant on every path that exists today and no test can
	// observe it. It stays as the backstop for a caller that passes an
	// unbounded ctx with a nil client — where the alternative is a boot blocking
	// indefinitely on a public URL — which is also why it must keep matching
	// ZDRCoverageTimeout rather than drifting to some other literal.
	if client == nil {
		client = &http.Client{Timeout: ZDRCoverageTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, zdrCorpusURL, nil)
	if err != nil {
		return fmt.Errorf("build ZDR corpus request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch ZDR corpus: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("fetch ZDR corpus: unexpected status %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read ZDR corpus: %w", err)
	}
	var corpus zdrCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		return fmt.Errorf("parse ZDR corpus: %w", err)
	}

	// The two incomplete-view cases. Neither can distinguish "not published"
	// from "not in the part we saw", so neither may produce ErrNoZDREndpoint.
	if len(corpus.Data) == 0 {
		return errors.New("ZDR corpus was empty; cannot conclude anything about coverage")
	}
	if IsPaginated(resp.Header) {
		return errors.New("ZDR corpus response was paginated; absence from a partial listing is not evidence")
	}

	covered := make(map[string]struct{}, len(corpus.Data))
	for _, e := range corpus.Data {
		if id := baseModelID(e.ModelID); id != "" {
			covered[id] = struct{}{}
		}
	}

	var missing []string
	for _, m := range models {
		if _, ok := covered[baseModelID(m)]; !ok {
			missing = append(missing, m)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("%w: %s", ErrNoZDREndpoint, strings.Join(missing, ", "))
}

// IsPaginated reports whether the response advertises a further page via an
// RFC 8288 `Link: <...>; rel="next"`. OpenRouter serves the ZDR corpus whole
// today; this is here so that if it ever stops, the check degrades to advisory
// instead of confidently reporting every model past the cut as uncovered. The
// doctor's price check reads the same corpus and applies it too.
func IsPaginated(h http.Header) bool {
	for _, v := range h.Values("Link") {
		if strings.Contains(strings.ToLower(v), `rel="next"`) {
			return true
		}
	}
	return false
}
