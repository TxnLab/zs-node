/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"

	"github.com/TxnLab/zs-node/internal/hfhub"
	"github.com/TxnLab/zs-node/internal/provenance"
)

// Provenance verdicts recorded on Model.Provenance.
const (
	// ProvenanceFrontier: the wire id is on the built-in closed-weights
	// whitelist, so it needs no source.
	ProvenanceFrontier = "frontier"
	// ProvenanceDerived: the id is itself an "org/model" pair, so the node
	// auto-derives source: "hf:<id>" at load — no `source:` needed in YAML.
	ProvenanceDerived = "derived"
	// ProvenanceSource: a source pointer was resolved (by the operator's
	// existing config, or proposed here from a HuggingFace lookup).
	ProvenanceSource = "source"
	// ProvenanceFails: no checkable identity. The always-on gate will DROP
	// this model from the advertised catalog at startup.
	ProvenanceFails = "fails"
)

// ResolveIdentity runs the node's always-on provenance gate over every
// discovered model and, for the ones that fail, tries to find the HuggingFace
// repo the id refers to so the wizard can propose a `source:` instead of
// letting the model be silently dropped at startup.
//
// This is the failure mode operators hit hardest: a config that loads fine and
// serves nothing, because the gate dropped every model and said so once in a
// startup WARN. Surfacing it at config-generation time is the point.
//
// existing maps model id → the operator's already-declared source (from
// --from), which always wins. offline skips the HuggingFace lookups.
func ResolveIdentity(ctx context.Context, rep *Report, existing map[string]string, offline bool, hc *http.Client) {
	var hub *hfhub.Client
	if !offline {
		hub = hfhub.New("", httpClientOrDefault(hc))
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	// Bound the HuggingFace-lookup fan-out (see maxDiscoveryConcurrency): a
	// gateway advertising hundreds of models would otherwise spawn a request
	// per model at once. Acquired before each goroutine so goroutine count and
	// concurrent requests are both capped.
	sem := make(chan struct{}, maxDiscoveryConcurrency)
	for i := range rep.Models {
		m := &rep.Models[i]

		// Non-chat models are excluded from the chat catalog anyway, so running
		// them through the provenance gate would only add a misleading "declare
		// a source" error for a model no source could make serveable as chat:
		//   - embedding: the node has no /v1/embeddings route;
		//   - image: served via the image_llm backend, provenance-exempt like
		//     the image-route models already are at runtime;
		//   - unsupported: an output modality (video/audio) the node can't serve.
		if m.Embedding || m.UnservableAsChat() {
			continue
		}

		// 1. An operator-declared source wins outright.
		if src := existing[m.ID]; provenance.IsWellFormedRef(src) {
			m.Source = src
			m.Provenance = ProvenanceSource
			m.setOrigin("source", OriginConfig)
			continue
		}
		// 2. Frontier whitelist — the whitelist entry IS the identity, so no
		//    source is emitted. That holds for the open-weights members too
		//    (GLM/Kimi): config.applyFrontierHFSources attaches their public HF
		//    repo at load, so writing it into the YAML would only pin today's
		//    curated value against a later correction (see derivedSourceFor).
		if _, ok := provenance.Frontier(m.ID); ok {
			m.Provenance = ProvenanceFrontier
			continue
		}
		// 3. The runner already named the artifact it serves (Kronk, from its
		//    models-directory layout — see discoverModels). This DOES emit a
		//    `source:`, unlike the two derivations below it: config.Load
		//    derives nothing for a bare file stem, so the generated YAML is
		//    what keeps the model advertisable if the runtime's native
		//    endpoints later require an admin token.
		//
		//    It sits ABOVE the id-shape rule on purpose. A runtime id that
		//    happens to contain a slash is not necessarily an org/model pair.
		//    Kronk's are "<org>/<file stem>[/<profile>]" from v1.31.4 and
		//    "<file stem>[/<profile>]" before it, and the HF repo is neither
		//    segment — it is the file's parent directory, typically "…-GGUF".
		//    So letting case 4 win would suppress the `source:` line AND leave
		//    config.Load to derive "hf:<org>/<file stem>", a well-formed ref
		//    naming a repo that does not exist. That fails the gate OPEN and
		//    buckets the model away from the peers serving the same weights,
		//    which is worse than being dropped. The runner's ref is exact rather
		//    than a guess, needs no network, and resolves offline, so it
		//    outranks both derivations.
		if provenance.IsWellFormedRef(m.Source) {
			m.Provenance = ProvenanceSource
			continue
		}
		// 4. The id is already an org/model pair, so config.inferModelSources
		//    derives "hf:<id>" at load. Emitting a redundant `source:` here
		//    would just be noise in the generated YAML.
		if isOrgModelPair(m.ID) {
			m.Provenance = ProvenanceDerived
			continue
		}
		// 5. Nothing checkable yet. Look for the repo this id names.
		//    Offline, there is nothing to look in — but the model still fails
		//    the gate, and saying so is the whole point. A silent drop here
		//    would produce a config that loads and serves nothing.
		if hub == nil {
			m.Provenance = ProvenanceFails
			rep.addFinding(gateFailure(m.ID,
				"the id is not an org/model pair and is not on the frontier whitelist; HuggingFace was not consulted (offline)"))
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(m *Model) {
			defer wg.Done()
			defer func() { <-sem }()
			ref, found := findHubRepo(ctx, hub, m)
			mu.Lock()
			defer mu.Unlock()
			if !found {
				m.Provenance = ProvenanceFails
				rep.addFinding(gateFailure(m.ID,
					"the id is not an org/model pair, is not on the frontier whitelist, and no matching HuggingFace repo was found"))
				return
			}
			m.Source = provenance.RefPrefix + ref
			m.Provenance = ProvenanceSource
			m.setOrigin("source", OriginHF)
			rep.addFinding(Finding{
				Severity: SeverityInfo,
				Model:    m.ID,
				Summary:  fmt.Sprintf("provenance source resolved to %s", m.Source),
				Detail:   "the id alone would not pass the always-on provenance gate",
				Hint:     "verify this is the repo your weights actually came from — the source is operator-attested, not proven.",
			})
		}(m)
	}
	wg.Wait()

	if !offline {
		enrichCoordinates(ctx, hub, rep)
	}
}

// gateFailure builds the finding for a model with no checkable identity. It
// is an error, not a warning: the always-on gate drops such a model from the
// advertised catalog, so a config that ships one loads cleanly and serves
// nobody — the hardest failure mode to diagnose after the fact.
func gateFailure(modelID, detail string) Finding {
	return Finding{
		Severity: SeverityError,
		Model:    modelID,
		Summary:  "model will be dropped by the provenance gate",
		Detail:   detail,
		Hint: fmt.Sprintf("declare zs.models[%q].source: \"hf:<org>/<model>\" pointing at the repo these weights come from. Without it the node advertises this model to nobody.",
			modelID),
	}
}

// findHubRepo tries the plausible HuggingFace repo refs for a model id and
// returns the first that resolves. Candidates come from the catalog match
// (models.dev ids are frequently the HF id) and from the id itself once its
// runtime decorations are stripped.
//
// The check only confirms the repo exists — it does not verify the served
// bytes match it. That is the weights-digest signal's job, and the finding
// text says so.
func findHubRepo(ctx context.Context, hub *hfhub.Client, m *Model) (string, bool) {
	for _, cand := range hubCandidates(m) {
		if hub.Coordinates(ctx, cand) != nil {
			return cand, true
		}
	}
	return "", false
}

// hubCandidates lists org/model refs worth trying for a model, most likely
// first. Only well-formed pairs are returned — a bare id with no org can't
// address a repo.
func hubCandidates(m *Model) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.Trim(strings.TrimSpace(s), "/")
		if s == "" || seen[s] || !isOrgModelPair(s) {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	add(m.ID)
	// The catalog key is "provider/model-id"; its model half is often the HF
	// name, and for open-weights entries the id itself is often "org/model".
	if m.CatalogID != "" {
		if _, rest, ok := strings.Cut(m.CatalogID, "/"); ok {
			add(rest)
		}
	}
	// Local runtimes serve paths and quant-decorated names: strip the
	// directory, any file extension, and the quant suffix.
	base := strings.TrimSuffix(path.Base(m.ID), ".gguf")
	if base != m.ID {
		add(base)
	}
	for _, key := range indexKeys(m.ID) {
		add(key)
	}
	return out
}

// isOrgModelPair reports whether an id is exactly "org/model" — the shape
// config.inferModelSources auto-derives a source from, and the only shape
// that can address a HuggingFace repo.
func isOrgModelPair(id string) bool {
	org, model, ok := strings.Cut(strings.TrimSpace(id), "/")
	return ok && org != "" && model != "" && !strings.Contains(model, "/")
}

// enrichCoordinates fills advisory taxonomy (family / parameters /
// quantization) from HuggingFace for every model with a usable repo ref. This
// is the weakest layer — anything the runtime reported already wins.
func enrichCoordinates(ctx context.Context, hub *hfhub.Client, rep *Report) {
	var wg sync.WaitGroup
	// Bound the fan-out — one HuggingFace GET per model, capped (see
	// maxDiscoveryConcurrency) so a huge catalog can't flood outbound requests.
	sem := make(chan struct{}, maxDiscoveryConcurrency)
	for i := range rep.Models {
		m := &rep.Models[i]
		ref := repoRef(m)
		if ref == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(m *Model, ref string) {
			defer wg.Done()
			defer func() { <-sem }()
			coords := hub.Coordinates(ctx, ref)
			if coords == nil {
				return
			}
			if coords.Family != "" && m.claim("family", OriginHF) {
				m.Family = coords.Family
			}
			if coords.Parameters > 0 && m.claim("parameters", OriginHF) {
				m.Parameters = coords.Parameters
			}
			if coords.Quantization != "" && m.claim("quantization", OriginHF) {
				m.Quantization = coords.Quantization
			}
		}(m, ref)
	}
	wg.Wait()
}

// repoRef returns the HuggingFace "org/model" this model resolves to — from a
// declared/proposed source, or from an id that is already a pair. Empty when
// the model has no HF identity (frontier models, image workflows).
func repoRef(m *Model) string {
	if m.Source != "" {
		if repo, ok := provenance.ParseRef(m.Source); ok {
			return repo
		}
	}
	if isOrgModelPair(m.ID) {
		return m.ID
	}
	return ""
}
