/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"context"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/hfhub"
)

// detailsExpand is the parsed `?expand=` field-group set for GET
// /v1/zs/details (SPEC §3c "Deep model details: the expand query
// parameter"). The bare list is lean — polled often, aggregated across
// operators; these opt-in groups carry the verbose / egress-bearing
// per-model detail and are assembled ONLY when the caller scopes to one
// model via `?model=`. This is the deep-path rail shared by both the
// taxonomy and integrity tracks.
type detailsExpand struct {
	// Coordinates requests the HuggingFace-discovered taxonomy (family /
	// parameters / quantization / variant) on top of the free config+runner
	// coordinates the lean list already carries. Filled by the taxonomy enricher.
	Coordinates bool
	// Digest requests the verbose weights-integrity detail (unverifiable
	// reason / per-file manifest) on top of the compact weights_digest the lean
	// list already carries. Filled by the integrity enricher. (The artifact pointer the digest
	// cross-checks against is `source`, which rides the lean list as the
	// identity key — not part of this deep group.)
	Digest bool
}

// any reports whether any expand field group was requested.
func (e detailsExpand) any() bool { return e.Coordinates || e.Digest }

// parseDetailsExpand reads the comma-separated `?expand=` values. Tokens
// compose (`expand=coordinates,digest` → both), repeated params accumulate,
// surrounding whitespace is tolerated, and unknown tokens are ignored
// (additive-forward, per SPEC §3c) rather than erroring.
func parseDetailsExpand(values url.Values) detailsExpand {
	var e detailsExpand
	for _, raw := range values["expand"] {
		for _, tok := range strings.Split(raw, ",") {
			switch strings.TrimSpace(tok) {
			case "coordinates":
				e.Coordinates = true
			case "digest":
				e.Digest = true
			}
		}
	}
	return e
}

// scopeModels filters the advertised catalog to a single id for the
// per-model deep path. Returns the (0- or 1-element) slice; an id the node
// does not currently serve yields an empty list — SPEC §3c: "an unserved id
// yields an empty models[]".
func scopeModels(models []inject.OperatorDetailsModel, id string) []inject.OperatorDetailsModel {
	for _, m := range models {
		if m.ID == id {
			return []inject.OperatorDetailsModel{m}
		}
	}
	return []inject.OperatorDetailsModel{}
}

// deepEnrichModels fills the requested verbose `?expand=` field groups for
// the scoped models, in place. The bare-list assembly (advertisedModels)
// deliberately omits these — they cost outbound egress or computation, so
// they ride this per-model deep path only (SPEC §3c). This is the deep-path
// rail/dispatch; the per-token enrichers are filled by the taxonomy enricher
// (coordinates → HuggingFace Hub) and the integrity enricher (digest →
// unverifiable reason / manifest). It is only reached when the caller paired
// `?expand=` with `?model=`, so the often-polled bare list never pays for it.
//
// Enricher hazard: the scoped entries are shallow copies (scopeModels), so their
// reference-typed fields (e.g. the Tags slice, and any *ModelCoordinates an
// enricher leaves in place) may alias shared config/discovery-snapshot data.
// Enrichers MUST **assign** a fresh value (`m.Coordinates = &ModelCoordinates{…}`),
// never mutate a shared pointee/backing array in place, or they corrupt the
// catalog for concurrent requests.
func (s *Server) deepEnrichModels(ctx context.Context, models []inject.OperatorDetailsModel, expand detailsExpand) {
	for i := range models {
		if expand.Coordinates {
			s.enrichCoordinatesDeep(ctx, &models[i])
		}
		if expand.Digest {
			s.enrichDigestDeep(ctx, &models[i])
		}
	}
}

// enrichCoordinatesDeep overlays HuggingFace-discovered taxonomy onto one model
// entry on the deep path (lazy + cached + fail-open). Precedence is
// config > HF > runner: the lean entry already carries config-over-runner
// coordinates, so HF fills only the fields config did NOT declare (HF beats the
// runner; config beats HF). No-op when HF discovery is disabled
// (zs.coordinates.discover_huggingface) or the id doesn't resolve to an
// org/model repo. See internal/hfhub for the lookup + cache.
func (s *Server) enrichCoordinatesDeep(ctx context.Context, m *inject.OperatorDetailsModel) {
	if s.hfHub == nil {
		return
	}
	ref := hfRepoRef(m)
	if ref == "" {
		return
	}
	hf := s.hfHub.Coordinates(ctx, ref)
	// Merge HF cardData.tags regardless of whether coordinates resolved — a model
	// may declare tags but no usable coordinates. CachedTags reads what the
	// Coordinates fetch just cached (no second fetch); nil on a transient miss.
	// Lean entries already carry these (cachedHFTags) once the startup warm runs,
	// but re-merging is idempotent and covers the brief pre-warm cold window.
	m.Tags = mergeModelTags(m.Tags, s.hfHub.CachedTags(ref))
	if hf == nil {
		return
	}
	// Re-resolve config so HF never overrides an operator-declared field
	// (config > HF > runner). The lean entry is the config-over-runner base;
	// HF fills only the fields config left unset.
	cc, hasCfg := s.cfg.Zs.CoordinatesFor(m.ID)
	c := inject.ModelCoordinates{}
	if m.Coordinates != nil {
		c = *m.Coordinates
	}
	if hf.Family != "" && !(hasCfg && cc.Family != "") {
		c.Family = hf.Family
	}
	if hf.Parameters != 0 && !(hasCfg && cc.Parameters != 0) {
		c.Parameters = hf.Parameters // HF's exact count beats the runner's approx
	}
	if hf.ActiveParameters != 0 && !(hasCfg && cc.ActiveParameters != 0) {
		c.ActiveParameters = hf.ActiveParameters
	}
	// Quantization is config > RUNNER > HF, not config > HF > runner: the runner
	// observes the actually-served weight format (LM Studio "Q4_K_M"), which is
	// ground truth, whereas HF reports the original repo's storage dtype
	// ("BF16") — a node serving a quantized GGUF must not have its real quant
	// overwritten by the upstream repo's. So HF fills only when the lean value
	// (config-or-runner) left it empty.
	if hf.Quantization != "" && c.Quantization == "" {
		c.Quantization = hf.Quantization
	}
	if hf.Variant != "" && !(hasCfg && cc.Variant != "") {
		c.Variant = hf.Variant
	}
	if c != (inject.ModelCoordinates{}) {
		m.Coordinates = &c
	}
}

// recordHFLookup is the hfhub.Observer wired onto s.hfHub (when discovery is
// enabled): it counts each HuggingFace coordinate lookup by outcome
// (zs_hf_coordinates_total) and logs it at DEBUG. ref / HTTP status /
// latency / the resolved taxonomy are safe to log — the non-retention invariant
// covers prompt/response content only, not public model identifiers. Runs on the
// deep-path request goroutine, so it stays cheap (a counter Inc + one line).
func (s *Server) recordHFLookup(ref string, outcome hfhub.Outcome, status int, latency time.Duration, coords *inject.ModelCoordinates) {
	s.hfm.RecordLookup(string(outcome))
	attrs := []any{
		slog.String("ref", ref),
		slog.String("outcome", string(outcome)),
		slog.Int("http_status", status),
		slog.Int64("latency_ms", latency.Milliseconds()),
	}
	if coords != nil {
		attrs = append(attrs,
			slog.String("family", coords.Family),
			slog.Uint64("parameters", coords.Parameters),
			slog.String("quantization", coords.Quantization),
			slog.String("variant", coords.Variant),
		)
	}
	s.log.Debug("hf coordinate lookup", attrs...)
}

// hfRepoRef derives an "org/model" HuggingFace repo id for the model — from its
// declared Source pointer ("hf:org/model@rev") when set, else the raw model id.
// The @revision suffix is dropped (the coordinate lookup queries the default
// branch). Returns "" when the result isn't a single org/model pair, so non-HF
// ids (e.g. "gpt-4o-mini") are skipped rather than guessed at.
func hfRepoRef(m *inject.OperatorDetailsModel) string {
	ref := m.Source
	if ref != "" {
		ref = strings.TrimPrefix(ref, "hf:")
	} else {
		ref = m.ID
	}
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	org, model, ok := strings.Cut(ref, "/")
	if !ok || org == "" || model == "" || strings.Contains(model, "/") {
		return ""
	}
	return ref
}

// enrichDigestDeep adds the verbose weights-integrity detail to one model entry
// on the deep ?expand=digest path, read from the node's startup weights
// snapshot. The compact weights_digest / weights_unverifiable already ride the
// lean list (set by advertisedModels); this adds the rare detail the
// often-polled bare list deliberately omits: for an UNVERIFIABLE model,
// WeightsUnverifiableReason (the enum behind the verdict — "no_local_weights" /
// "image_model" / "hash_failed"); for a VERIFIABLE model, WeightsDigestTrust
// (the provenance tier behind the digest — "node_supervised" /
// "runtime_attested" / "operator_declared" / "operator_pinned", see that field's
// godoc for the full trust discussion) plus WeightsRegistryMatch (whether the
// Source repo publishes that digest). The unverifiable and verifiable halves are
// mutually exclusive, mirroring weightsResult's own digest-or-reason split
// (weightsResult.unverifiable). No-op before the
// background compute's first publish. (The artifact pointer the digest
// cross-checks against is the model's Source, already on the lean list as the
// identity key — not duplicated here. The per-file manifest breakdown promised
// by SPEC §3c is still deferred.)
func (s *Server) enrichDigestDeep(_ context.Context, m *inject.OperatorDetailsModel) {
	wr, ok := s.weightsDigest(m.ID)
	if !ok {
		return
	}
	// BOTH branches write the whole pair, rather than trusting what
	// advertisedModels already wrote. The two reads are of the snapshot
	// POINTER, not of one value, so a re-publish landing between them would
	// otherwise emit an entry carrying halves of two different verdicts — a
	// reason riding without its flag, or a digest beside unverifiable:true —
	// and this type's own godoc calls those halves mutually exclusive.
	//
	// That window is no longer theoretical. ComputeWeightsDigestsAtBoot
	// publishes a second time when the serving runtime answers after a wait, so
	// the unverifiable -> runtime_attested transition is a routine boot event
	// rather than something that cannot happen.
	if wr.unverifiable() {
		m.WeightsDigest = ""
		m.WeightsUnverifiable = true
		m.WeightsUnverifiableReason = wr.Reason
		return
	}
	m.WeightsDigest = wr.Digest
	m.WeightsUnverifiable = false
	m.WeightsUnverifiableReason = ""
	m.WeightsDigestTrust = wr.Trust
	m.WeightsRegistryMatch = wr.RegistryMatch
	m.WeightsRegistryPath = wr.RegistryPath
	m.WeightsDeclarationConflict = wr.DeclarationConflict
}

// cachedHFTags returns the HF cardData.tags already cached for this model's repo
// ref, or nil. Cache-only (never an HF fetch), so it is safe on the lean
// advertisedModels hot path — the served set is pre-warmed by WarmHuggingFaceTags.
// Nil when discovery is disabled (s.hfHub nil) or the id doesn't resolve to an
// org/model repo (hfRepoRef "").
func (s *Server) cachedHFTags(m *inject.OperatorDetailsModel) []string {
	if s.hfHub == nil {
		return nil
	}
	ref := hfRepoRef(m)
	if ref == "" {
		return nil
	}
	return s.hfHub.CachedTags(ref)
}

// mergeModelTags unions operator-config tags with HF-discovered cardData.tags into
// a fresh, de-duplicated slice: config tags first (in their declared order), then
// any HF tag not already present, compared case-insensitively. Returns nil when
// both are empty. ALWAYS allocates, so the result never aliases the caller's
// config backing array — important on the deep path, whose scoped entries share
// slices with the catalog snapshot (see deepEnrichModels). HF tags live only in
// this advertised-response layer; they never feed config or the policy hash.
func mergeModelTags(configTags, hfTags []string) []string {
	if len(configTags) == 0 && len(hfTags) == 0 {
		return nil
	}
	out := make([]string, 0, len(configTags)+len(hfTags))
	seen := make(map[string]struct{}, len(configTags)+len(hfTags))
	add := func(tags []string) {
		for _, t := range tags {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			k := strings.ToLower(t)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, t)
		}
	}
	add(configTags)
	add(hfTags)
	if len(out) == 0 {
		return nil
	}
	return out
}

// WarmHuggingFaceTags pre-fetches HF coordinates+tags for every configured model
// with a resolvable HF repo ref, so the lean /v1/zs/details list can serve
// cardData.tags from cache without an on-request HF fetch. No-op when discovery
// is disabled (s.hfHub nil — relay-only nodes, or coordinates.discover_huggingface:
// false). main.go launches it in a goroutine under the daemon context; the work is
// bounded + fail-open inside hfhub.Warm.
func (s *Server) WarmHuggingFaceTags(ctx context.Context) {
	if s.hfHub == nil {
		return
	}
	cfg := s.cfg.Zs
	refs := make([]string, 0, len(cfg.Models))
	seen := make(map[string]struct{}, len(cfg.Models))
	for id := range cfg.Models {
		src, _ := cfg.SourceFor(id)
		ref := hfRepoRef(&inject.OperatorDetailsModel{ID: id, Source: src})
		if ref == "" {
			continue
		}
		if _, dup := seen[ref]; dup {
			continue
		}
		seen[ref] = struct{}{}
		refs = append(refs, ref)
	}
	if len(refs) == 0 {
		return
	}
	s.log.Info("warming HuggingFace model tags", slog.Int("refs", len(refs)))
	s.hfHub.Warm(ctx, refs)
}
