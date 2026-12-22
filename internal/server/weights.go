/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/hfhub"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/provenance"
)

// runtimeIntegrityTimeout bounds the one management fetch this pass makes
// against the serving runtime.
//
// It exists because the provider's own HTTP client carries NO timeout —
// llm.openai.timeout stays 0 by design, since the same client pumps unbounded
// SSE streams — and ComputeWeightsDigests runs under the daemon-lifetime
// context. A runtime that accepts the connection and then never answers would
// otherwise block this pass before its first model, so the snapshot is never
// published and the node advertises NO weights fields at all: strictly worse
// than the pre-feature state this feature is supposed to degrade to. The
// discovery twin of this call is bounded the same way, by
// llm.health_check.timeout on the HealthMonitor's probe.
const runtimeIntegrityTimeout = 15 * time.Second

// weightsRuntimeRetryAttempts / weightsRuntimeRetryDelay bound the boot-time
// wait for a runtime that has not started listening yet: six retries doubling
// from 5s, so 5+10+20+40+80+160 = 315s of sleeping, plus up to six fetch
// timeouts. That covers an engine that binds its API late without leaving a
// node which will NEVER answer retrying for the life of the process.
//
// weightsRuntimeRetryBudget is the sleep total, stated here rather than
// recomputed at the log site: an operator reading "gave up" needs to know how
// long it waited, and a number derived twice is a number that disagrees. It is
// pinned against the other two by TestWeightsRuntimeRetryBudgetMatchesTheSchedule.
const (
	weightsRuntimeRetryAttempts = 6
	weightsRuntimeRetryDelay    = 5 * time.Second
	weightsRuntimeRetryBudget   = 315 * time.Second
)

// weightsResult is one model's resolved advisory weights-integrity signal,
// computed once at startup and cached in Server.weightsDigests. Digest is the
// "sha256:<hex>" when the node hashed local files, took the serving runtime's
// attested digest, or copied an operator pin; an empty Digest is the
// unverifiable verdict, and carries an enum Reason (config.WeightsReason*)
// saying why. Trust is the provenance tier (config.WeightsTrust*) behind a
// verifiable Digest — empty when unverifiable. RegistryMatch
// (config.WeightsRegistry*) is the independent corroboration verdict for that
// Digest, and is orthogonal to Trust. DeclarationConflict records that an
// operator-declared digest was overridden because the serving runtime reported a
// different artifact. See SPEC §3c (?expand=digest).
type weightsResult struct {
	Digest              string
	Reason              string
	Trust               string
	RegistryMatch       string
	RegistryPath        string
	DeclarationConflict bool
	// Parts holds the per-part content digests behind a SPLIT set's composite
	// Digest, and is never advertised — it exists so corroborateWeights can ask
	// the registry the only question that has an answer there. The composite is
	// minted by us and published by no repo, so looking IT up would return
	// mismatch on every honest split model; the parts are what HuggingFace
	// actually publishes.
	Parts []string
}

// unverifiable reports that no digest could be advertised for this model.
//
// Derived rather than stored, because the wire type carries both halves
// (inject.OperatorDetailsModel keeps weights_digest and weights_unverifiable for
// proto/TS parity) and a second in-process copy of the same fact can only drift
// out of step with it. Every producer below returns one or the other, and this
// is what makes that structural instead of a convention the struct's own doc
// asserts and nothing enforces.
func (r weightsResult) unverifiable() bool { return r.Digest == "" }

// ComputeWeightsDigests resolves and computes the advisory weights digest for
// every configured model, then publishes the snapshot atomically. The heavy
// file hashing (multi-GB safetensors) happens here, so main.go runs it in a
// background goroutine — until the first publish, advertisedModels reads an
// empty snapshot and advertises neither weights field (the "pre-feature"
// state). Self-contained and re-runnable; tests call it synchronously.
//
// It NEVER fails: a missing/unreadable file degrades that model to
// unverifiable(hash_failed) rather than aborting, because the digest is
// advisory and must never block boot. Honors ctx cancellation between models,
// in which case it returns having published nothing.
//
// The return says only that a runtime reporter EXISTS and could not be reached
// — never that the pass failed. ComputeWeightsDigestsAtBoot is the one caller
// that acts on it; everything else can ignore it, and tests do.
func (s *Server) ComputeWeightsDigests(ctx context.Context) (runtimeUnreachable bool) {
	runtime, runtimeUnreachable := s.runtimeWeightsIntegrity(ctx)
	s.computeWeightsDigestsWith(ctx, runtime)
	return runtimeUnreachable
}

// computeWeightsDigestsWith is the pass itself, against an already-fetched
// runtime report. Split out because the report is the only part worth
// RETRYING: this half re-reads and re-hashes every operator-declared file set,
// which is multi-GB work on the models this feature exists for.
func (s *Server) computeWeightsDigestsWith(ctx context.Context, runtime map[string]llm.ModelWeightsIntegrity) {
	models := s.cfg.Zs.Models
	// One shot, outside the loop: the discovery snapshot that resolveModelSource
	// needs to name each model's source repo.
	zs := s.cfg.Zs
	discovered, _ := s.upstreamDiscovered(ctx)

	out := make(map[string]weightsResult, len(models))
	// Memoize by resolved file-set so the same weights backing several ids are
	// hashed only ONCE per pass — a large GGUF served under multiple names costs
	// one read, not one per name. Only file-backed sources are keyed (pins,
	// runtime-reported digests, and unverifiable verdicts do no I/O, so there is
	// nothing to dedup).
	byFileSet := make(map[string]weightsResult)
	for id := range models {
		select {
		case <-ctx.Done():
			return
		default:
		}
		src := s.cfg.WeightsSourceFor(id)
		key := weightsFileSetKey(src)
		res, cached := weightsResult{}, false
		if key != "" {
			res, cached = byFileSet[key]
		}
		ri, hasRuntime := runtime[id]
		if !cached {
			res = s.resolveWeightsResult(id, src, ri, hasRuntime)
			if key != "" {
				byFileSet[key] = res
			}
		}
		// Reconciliation is outside the memo for the same reason corroboration
		// is: the runtime's report is PER MODEL ID, so two ids sharing one
		// declared file set can disagree with their runtime independently.
		// Copying one id's verdict onto the other would either invent a conflict
		// or hide one. It runs BEFORE corroboration so the registry is queried
		// for the digest actually advertised.
		res = s.reconcileWithRuntime(id, res, ri, hasRuntime)
		// Corroboration is deliberately OUTSIDE the file-set memo: two ids can
		// share one weights file and still declare different source repos, and
		// copying one id's verdict onto the other would attribute a match to a
		// repo that was never read. The repo fetch behind it is itself cached
		// (per repo@revision, in hfhub), so this stays one lookup per repo.
		out[id] = s.corroborateWeights(ctx, id, s.corroborationSource(&zs, discovered, id), res)
	}
	s.weightsDigests.Store(&out)
	// After the Store, never before: the minter reads the snapshot synchronously,
	// so poking first would re-attest the catalog this pass just replaced.
	if s.onWeightsPublished != nil {
		s.onWeightsPublished()
	}
}

// SetOnWeightsPublished wires the re-mint poke. Call it before launching
// ComputeWeightsDigestsAtBoot — that goroutine is the only reader, and its
// launch is what establishes the happens-before, so there is no lock here.
func (s *Server) SetOnWeightsPublished(fn func()) { s.onWeightsPublished = fn }

// ComputeWeightsDigestsAtBoot is the daemon's entry point: one pass, then more
// while the serving runtime's integrity surface has not answered yet.
//
// THE FAILURE THIS PREVENTS WAS MEASURED, and it is silent. ComputeWeightsDigests
// is fired once at startup, concurrently with everything else; on a
// shared-namespace GPU deployment the node reached the fetch in milliseconds
// and the engine's API began listening ~30 seconds later. The refusal was taken
// as "this runtime reports no integrity", and because nothing re-runs the pass,
// the node advertised no weights digest AT ALL for the rest of the process —
// degrading the whole runtime_attested tier to the pre-feature state on EVERY
// cold boot, while every other check reported healthy.
//
// A compose that waits for the engine to be healthy fixes the same thing from
// the outside, and the shipped one now does. This exists because that fix lives
// in a document each operator edits, and the cost of getting it wrong is a
// capability that fails silently rather than loudly.
//
// It retries ONLY the unreachable case. A non-2xx is the backend answering, and
// on Kronk that is the ordinary authorization-mode gate — retrying it would add
// this whole budget to the boot of every node that has deliberately not opened
// the surface, to re-read an answer that cannot change.
//
// EXACTLY TWO PASSES AT MOST, and only the FETCH is retried between them. The
// pass re-reads and re-hashes every operator-declared file set, which is
// multi-GB work on the models this feature exists for and would otherwise run
// once per attempt while the node is already serving. A retry loop around the
// whole pass also re-queries the registry, so a repeat could LOSE a match that
// the first pass established, if the registry went unreachable meanwhile.
//
// The first pass publishes before any retry, so operator-declared pins and
// hashed file sets are advertised immediately; the second runs only when the
// runtime finally answers, and only adds its evidence on top.
func (s *Server) ComputeWeightsDigestsAtBoot(ctx context.Context) {
	if !s.ComputeWeightsDigests(ctx) {
		return
	}
	runtime, ok := s.awaitRuntimeWeightsIntegrity(ctx)
	if !ok {
		return
	}
	s.computeWeightsDigestsWith(ctx, runtime)
}

// awaitRuntimeWeightsIntegrity re-fetches the runtime's integrity report while
// the runtime is merely not listening yet, and reports whether it answered.
func (s *Server) awaitRuntimeWeightsIntegrity(ctx context.Context) (map[string]llm.ModelWeightsIntegrity, bool) {
	delay := s.weightsRetryDelay
	if delay <= 0 {
		delay = weightsRuntimeRetryDelay
	}
	// The first fetch already happened in the caller's pass, so this counts the
	// RETRIES and the budget below is the total wait, not the total attempts.
	for attempt := 1; attempt <= weightsRuntimeRetryAttempts; attempt++ {
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(delay):
		}
		delay *= 2

		report, unreachable := s.runtimeWeightsIntegrity(ctx)
		if !unreachable {
			// Answered — either with a report, or with a permanent verdict that
			// re-running the pass would only re-confirm. Re-run only for a
			// report, since the pass is expensive.
			if report == nil {
				return nil, false
			}
			s.log.Info("the serving runtime answered its weights-integrity surface after a wait; "+
				"republishing the weights snapshot with its attestation",
				slog.Int("retries", attempt))
			return report, true
		}
	}
	s.log.Warn("the serving runtime never answered its weights-integrity surface within the boot budget; "+
		"this node advertises operator-declared weights only, with no runtime attestation. If the engine "+
		"starts slowly, make the node's compose wait for it to be HEALTHY rather than merely started",
		slog.Int("retries", weightsRuntimeRetryAttempts),
		slog.Duration("waited", weightsRuntimeRetryBudget))
	return nil, false
}

// corroborationSource is resolveModelSource with one extra gate: a source that
// is nothing but config's own INFERENCE is not a repo worth corroborating
// against, so it yields "" (which corroborateWeights reads as "unchecked").
//
// resolveModelSource stays the single resolver — this only refuses to act on
// its weakest rung. That rung fails OPEN by design (an inferred `hf:` ref
// naming a nonexistent repo is preferred to dropping the model from the
// catalog), which is right for the identity gate and wrong here: comparing a
// real digest against a guessed repo can only mislead. Usually the guess 404s
// and lands on `unchecked` anyway, but a guess that happens to name a real repo
// would publish `mismatch` — an operator-facing accusation — about a repo the
// operator never claimed.
//
// The case that makes this more than theoretical is a boot-time one: when the
// backend was unreachable at warm-up (main.go logs and continues), the
// discovery snapshot is empty for this whole pass, so every runner-sourced
// model — every Kronk model, which reconstructs `hf:org/repo@rev` from its
// models directory — falls through to exactly that guess, and the verdict is
// cached for the process lifetime.
func (s *Server) corroborationSource(cfg *config.HayaiConfig, discovered map[string]llm.DiscoveredModel, id string) string {
	if cfg.SourceIsInferred(id) && discovered[id].Source == "" {
		return ""
	}
	return s.resolveModelSource(cfg, discovered, id)
}

// runtimeWeightsIntegrity asks the serving runtime which weights artifact it
// loaded for each model, or returns nil when the provider can't say.
//
// Called ONCE per ComputeWeightsDigests pass rather than riding discovery,
// because on Kronk this surface shares the admin grant that gates
// /kronk/models — putting it on the HealthMonitor's tick would add a
// management-authenticated fetch every probe interval to re-read a value that
// only moves when the operator swaps a file and restarts. See
// llm.WeightsIntegrityReporter.
//
// Failure is not an error condition here. The surface being unreachable is the
// EXPECTED state on any Kronk running an authorization mode other than `open`,
// and the consequence is only that these models fall back to whatever config
// declares — the same place they were before this existed.
// retryableIntegrityFetch reports whether err is worth asking again about.
//
// The rule is NARROW on purpose: only a transport failure that reached the
// network layer (*net.OpError — a refused dial, an unreachable host, a reset)
// or a fetch that ran out of its own bounded time. Everything else is a
// permanent answer, and three of those are easy to mistake for outages:
//
//   - a non-2xx is the backend ANSWERING, and on Kronk that is the ordinary
//     authorization-mode gate. It reads the same on every attempt.
//   - a 200 whose body does not parse is a defect in what the runtime sent.
//   - a malformed base_url fails before any request is built.
//
// Retrying any of those buys the whole boot budget to re-derive an answer that
// cannot change. The earlier form of this predicate — "anything that is not a
// non-2xx" — swept up the second and third.
func retryableIntegrityFetch(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		// The bounded child context expired: the runtime accepted the
		// connection and did not answer in time, which is what a runtime still
		// bringing itself up looks like.
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr)
}

// The second return is true only when a reporter EXISTS and the request never
// reached it. See ComputeWeightsDigestsAtBoot for why that case cannot be
// treated as a verdict.
//
// An ANSWER is taken at face value, including an empty one, and that is safe
// for the reason the retry exists at all: Kronk reports this off its on-disk
// models index rather than off loaded state. Verified on an H200 — the node
// took a complete, correct report about a 62GB model roughly seven minutes
// before that model finished loading onto the device. So "the API is up but the
// weights are not ready" is not a state this can observe, and waiting for one
// would be waiting for something that never arrives.
func (s *Server) runtimeWeightsIntegrity(ctx context.Context) (map[string]llm.ModelWeightsIntegrity, bool) {
	reporter, ok := llm.WeightsIntegrityReporterOf(s.provider)
	if !ok {
		s.log.Debug("provider does not report runtime weights integrity")
		return nil, false
	}
	// Bounded child context — see runtimeIntegrityTimeout for why the caller's
	// context is not enough on its own.
	fetchCtx, cancel := context.WithTimeout(ctx, runtimeIntegrityTimeout)
	defer cancel()
	report, err := reporter.WeightsIntegrity(fetchCtx)
	if err != nil {
		unreachable := retryableIntegrityFetch(err) && ctx.Err() == nil
		s.log.Info("runtime weights integrity unavailable; models fall back to operator-declared weights "+
			"(on Kronk this surface needs an ADMIN token under every KRONK_AUTHORIZATION_MODE except 'open')",
			slog.Any("err", err), slog.Bool("retryable", unreachable))
		return nil, unreachable
	}
	s.dropIncompleteShardSets(report)
	return report, false
}

// dropIncompleteShardSets removes any report whose own artifact NAME says it is
// one shard of several while the report carries no complete set.
//
// THE FAILURE THIS PREVENTS HAPPENED. A pull that fetched only shard 1 of a
// two-shard GGUF left the runtime reporting a single verified artifact,
// `…-00001-of-00002.gguf`. Every downstream check then behaved correctly on the
// evidence it was given: the digest was real, HuggingFace published exactly
// those bytes, and the node logged weights_digest_trust=runtime_attested with
// weights_registry_match=matched — about a model missing 11.5GB of itself, which
// could not load at all. The boot probe caught the load failure, so nothing was
// ever served; what was wrong was the CLAIM, and it was wrong in the direction
// that reads as reassuring.
//
// IT COMPARES TWO COUNTS, NOT A NAME. The provider reports how many artifacts
// the set DECLARES (llm.ModelWeightsIntegrity.DeclaredShards, read from the
// files' own `-NNNNN-of-NNNNN` suffix) and how many it actually HAS. Only their
// disagreement reveals the half-downloaded case, and keeping the filename read
// on the provider's side of the boundary means nothing here matches on a name —
// which is the rule this package holds everywhere else, for the good reason that
// runtimes rename on download.
//
// Both partial shapes have to be caught, and the second is the one that hides:
// a single artifact declaring "of 2", and a SPLIT report holding 2 verified
// parts that declare "of 3". The second looks healthy from every other angle —
// the parts are real, verified, and published by the registry — so the arity is
// the only thing that contradicts it.
//
// Dropping is the right response rather than downgrading: absent means "no
// runtime signal", so the model falls back to whatever the operator declared and
// is advertised without a runtime attestation. Advertising a digest that
// describes part of the weights would be worse than advertising none.
func (s *Server) dropIncompleteShardSets(report map[string]llm.ModelWeightsIntegrity) {
	for id, ri := range report {
		declared := ri.DeclaredShards
		if declared <= 1 {
			continue
		}
		// A single-artifact report has one part by definition; a split report
		// carries them explicitly.
		held := len(ri.Parts)
		if !ri.Split {
			held = 1
		}
		if held == declared {
			continue
		}
		delete(report, id)
		s.log.Warn("the serving runtime holds fewer weight artifacts than the set declares — the weights "+
			"on disk are incomplete, so no digest is advertised for this model. Re-pull it by canonical id "+
			"or `<owner>/<repo>:<tag>`, never by a direct file URL: a URL fetches only the file named and "+
			"leaves the set short.",
			slog.String("model", id),
			slog.String("artifact", ri.Filename),
			slog.Int("shards_declared", declared),
			slog.Int("shards_held", held))
	}
}

// reconcileWithRuntime checks an operator-DECLARED digest (a pin, or a hashed
// file set) against what the serving runtime independently reports loading, and
// prefers the runtime's value when they disagree.
//
// This closes the cheapest attack on the whole weights chain. An operator who
// wants to claim a frontier model they do not serve does not need to defeat
// anything cryptographic — they paste that model's real digest, copied off its
// public registry page, into `weights.digest`. That costs one config line, and
// it defeats the registry cross-check *by construction*, because the claim and
// the corroboration then come from the same page. The one thing it cannot
// silence is the operator's own runtime, which reports the artifact it actually
// loaded. So: when the two disagree, the assertion loses to the evidence.
//
// Three gates keep it from firing on anything but a real disagreement:
//
//   - Only a VERIFIED runtime digest counts. An unverified one is typically the
//     runtime echoing a pointer it downloaded rather than hashing local bytes,
//     so treating it as evidence would let a stale runtime record contradict a
//     perfectly good operator declaration.
//   - Only the operator-declared tiers are reconciled. node_supervised is the
//     node hashing the path it launched itself, which no relayed claim outranks
//     (and no such provider reports integrity anyway); runtime_attested has
//     nothing to disagree with.
//   - There must be a runtime digest to compare. A SPLIT set has none on the
//     report itself — the parts are the evidence — so its composite is minted
//     here first. That is only sound because both producers now fold the same
//     way: config.ComputeSplitWeightsDigest and config.ComputeWeightsDigest
//     share one preimage over CONTENT digests, so a declared file list and a
//     runtime part report of the same bytes agree. They did not always, and
//     while they didn't this case had to be skipped outright or it reported a
//     conflict against an operator who declared exactly what their runtime
//     loaded. If the two schemes are ever allowed to diverge again, this must go
//     back to skipping.
//
// A conflict is NOT a fraud finding and the WARN must not read as one. The
// honest version is common: an operator pins the digest of a model's ORIGINAL
// repo while serving a legitimate GGUF quantization of it, and the two are
// genuinely different bytes. What makes the signal worth surfacing either way is
// that the operator is the one who can explain it.
func (s *Server) reconcileWithRuntime(id string, res weightsResult, runtime llm.ModelWeightsIntegrity, hasRuntime bool) weightsResult {
	if !hasRuntime || !runtime.Verified {
		return res
	}
	// A split report carries Parts, never a Digest (the provider reports
	// evidence; config owns the scheme), so the comparable value is minted here.
	// A set whose parts cannot be folded has nothing to compare and is left
	// alone rather than treated as a disagreement.
	runtimeDigest := runtime.Digest
	if runtime.Split {
		folded, err := config.ComputeSplitWeightsDigest(runtime.Parts)
		if err != nil {
			return res
		}
		runtimeDigest = folded
	}
	if runtimeDigest == "" {
		return res
	}
	if res.Trust != config.WeightsTrustOperatorPinned && res.Trust != config.WeightsTrustOperatorDeclared {
		return res
	}
	if res.Digest == runtimeDigest {
		// Agreement. The operator's declaration is corroborated by their own
		// runtime, which is strictly more than either tier claims alone — but it
		// is reported as runtime_attested rather than inventing a fifth tier,
		// since that is the stronger of the two productions and the digest is
		// the same either way. On a split set this is the case the scheme
		// unification bought: declaring the parts and letting the runtime report
		// them now reach the same value.
		res.Trust = config.WeightsTrustRuntimeAttested
		if len(res.Parts) == 0 {
			// An operator PIN agreeing with a split report has no parts of its
			// own, and corroboration must not be left asking the registry about
			// the fold. Costs nothing when the runtime reported none either.
			res.Parts = runtime.Parts
		}
		return res
	}
	s.log.Warn("declared weights digest disagrees with the artifact the serving runtime reports it loaded — "+
		"advertising the runtime's digest instead. Expected if you pinned the original repo's digest while "+
		"serving a quantization of it, or declared a file set that isn't what the backend loaded; otherwise "+
		"check zs.models[].weights against what the backend is actually running.",
		slog.String("model", id),
		slog.String("declared_digest", res.Digest),
		slog.String("runtime_digest", runtimeDigest),
		slog.String("runtime_artifact", runtime.Filename),
		slog.String("declared_trust", res.Trust))
	return weightsResult{
		Digest:              runtimeDigest,
		Trust:               config.WeightsTrustRuntimeAttested,
		DeclarationConflict: true,
		// Carried so corroboration still asks the registry about the parts
		// rather than the composite it cannot publish.
		Parts: runtime.Parts,
	}
}

// corroborateWeights fills in the registry verdict for one model: does the
// public registry behind its source pointer publish this exact content digest?
//
// Runs for every VERIFIABLE digest regardless of how it was produced — a
// node-hashed GGUF, a runtime-attested artifact, an operator pin — because the
// question is the same in each case and the answer is most valuable exactly
// where the digest is strongest (a node that hashed its own served file AND is
// corroborated by the repo it claims is the best evidence available short of
// hardware attestation). Unverifiable models get no verdict: there is no digest
// to corroborate.
//
// Fail-open in every direction: no source, no HF client, an unreadable repo, a
// truncated listing — all land on "unchecked" rather than an accusation.
func (s *Server) corroborateWeights(ctx context.Context, id, source string, res weightsResult) weightsResult {
	if res.unverifiable() {
		return res
	}
	res.RegistryMatch = config.WeightsRegistryUnchecked
	if s.hfHub == nil {
		return res
	}
	repo, revision := hfRepoRevision(source)
	if repo == "" {
		return res
	}
	// A SPLIT set is looked up BY ITS PARTS, never by the composite. The
	// composite is minted here and published by no registry, so asking about it
	// would answer `mismatch` for every honest split model — an operator-facing
	// accusation manufactured by our own digest scheme. The parts are the bytes
	// HuggingFace actually publishes, and requiring all of them is what keeps
	// the verdict meaningful.
	verdict, path := hfhub.VerdictUnchecked, ""
	if len(res.Parts) > 0 {
		verdict = s.hfHub.PublishedDigests(ctx, repo, revision, res.Parts)
	} else {
		verdict, path = s.hfHub.PublishedDigest(ctx, repo, revision, res.Digest)
	}
	switch verdict {
	case hfhub.VerdictMatched:
		res.RegistryMatch = config.WeightsRegistryMatched
		// The repo-relative path is advertised, not just logged: it is what lets
		// a client deep-link to the artifact's own registry page, which prints
		// the very digest being claimed. A verdict a reader can go check beats
		// one they have to take our word for, and the whole block is
		// self-reported — so handing over the receipt is the point.
		// Empty for a split set, and that is not an omission: no registry page
		// prints a composite, so naming one arbitrary part would hand the reader
		// a receipt for a value other than the one advertised.
		res.RegistryPath = path
		s.log.Info("weights digest corroborated by the source repository",
			slog.String("model", id), slog.String("source", source),
			slog.String("digest", res.Digest), slog.String("published_as", path),
			slog.Int("parts", len(res.Parts)))
	case hfhub.VerdictMismatch:
		res.RegistryMatch = config.WeightsRegistryMismatch
		// WARN, not an error: this is advisory and never gates anything. It is
		// worth an operator's attention because the honest explanations are all
		// things they would want to know they had done (serving a locally
		// requantized or repacked copy, or a source: pointing at a repo that has
		// since re-uploaded the file), and the dishonest one is worth catching.
		s.log.Warn("weights digest is NOT published by the repository this model declares as its source — "+
			"advertising it as a mismatch. Expected if you serve a locally requantized or repacked copy, "+
			"or if the repo re-uploaded the file after you pulled it; otherwise check zs.models[].source.",
			slog.String("model", id), slog.String("source", source),
			slog.String("digest", res.Digest))
	}
	return res
}

// hfRepoRevision splits a source pointer ("hf:org/model" or
// "hf:org/model@revision") into the repo id and the revision, defaulting the
// revision when none is pinned. Returns ("", "") for anything that isn't a
// well-formed HF ref — a frontier-whitelisted id with no public repo, an
// operator's non-HF scheme, or an empty source.
func hfRepoRevision(source string) (repo, revision string) {
	repo, ok := provenance.ParseRef(source)
	if !ok {
		return "", ""
	}
	if _, rev, found := strings.Cut(source, "@"); found && rev != "" {
		return repo, rev
	}
	return repo, hfhub.DefaultRevision
}

// weightsFileSetKey returns a stable memo key for a file-backed weights source
// (the only case with real hashing cost), or "" for a pinned or unverifiable
// source (no I/O to dedup). The NUL separators keep the key unambiguous across
// root/file/trust boundaries. Order-sensitive by design — two ids that declare
// the same files in a different order fall back to hashing each, which is
// correct (just not maximally deduped); the digest itself is order-independent.
// Trust is folded in too: two ids can share the exact same on-disk file (e.g.
// one reaches it via the provider:local fallback, another via an explicit
// weights.files pointing at the same path) while carrying DIFFERENT trust tiers
// (node_supervised vs operator_declared) — memoizing on file identity alone
// would silently copy whichever id happened to resolve first onto the other.
func weightsFileSetKey(src config.WeightsSource) string {
	if src.PinnedDigest != "" || src.Unverifiable || len(src.Files) == 0 {
		return ""
	}
	return src.Root + "\x00" + strings.Join(src.Files, "\x00") + "\x00" + src.Trust
}

// resolveWeightsResult turns a config.WeightsSource verdict into a cached
// weightsResult, performing the actual file hashing for file-backed models.
// Operator pins, runtime-reported digests, and unverifiable verdicts cost no I/O.
//
// runtime is what the serving runtime says about this model's weights artifact,
// and hasRuntime distinguishes "the runtime said nothing about this id" from a
// zero value. It is consulted at exactly one rung — see the case below.
func (s *Server) resolveWeightsResult(id string, src config.WeightsSource, runtime llm.ModelWeightsIntegrity, hasRuntime bool) weightsResult {
	switch {
	case src.PinnedDigest != "":
		// Tier-3 / CVM-baked pin: advertised verbatim, no I/O.
		s.log.Info("weights digest pinned", slog.String("model", id), slog.String("digest", src.PinnedDigest))
		return weightsResult{Digest: src.PinnedDigest, Trust: src.Trust}
	case hasRuntime && src.Unverifiable && src.Reason == config.WeightsReasonNoLocalWeights:
		// The runtime knows an artifact for a model the node itself has no bytes
		// for. This rung sits BELOW both operator opt-ins (a pin and a declared
		// file set are deliberate operator statements and keep winning) and is
		// reached only for the specific verdict "remote provider, nothing local
		// to hash" — never for an image-route model, whose identity is a
		// workflow rather than a weights repo, and never in place of
		// provider:local's supervised hash, which is a stronger claim than a
		// relayed one.
		switch {
		case !runtime.Verified:
			// The runtime holds a digest but won't vouch for it against the file
			// on disk. Withheld rather than advertised — see
			// WeightsReasonRuntimeUnverified.
			//
			// ORDERED ABOVE THE SPLIT RUNG, which is a change from when a split
			// set was unverifiable by definition: a partially-verified split set
			// now reports the reason that is actually true of it, rather than
			// blaming the shape for a verification failure.
			return weightsResult{Reason: config.WeightsReasonRuntimeUnverified}
		case runtime.Split:
			// A multi-part set: the composite over its part CONTENT digests.
			// Every model above HuggingFace's 50GB per-file cap has this shape,
			// so before this the runtime_attested tier could not cover a single
			// frontier-scale model. See config.ComputeSplitWeightsDigest for why
			// the composite is content-only and how it differs from the declared
			// multi-file manifest.
			digest, err := config.ComputeSplitWeightsDigest(runtime.Parts)
			if err != nil {
				// Fewer than two usable parts. Degrade to the shape verdict
				// rather than mint something no peer reproduces — the digest is
				// advisory and a wrong one is worse than none.
				s.log.Info("runtime reports split weights with no usable composite; advertising no digest",
					slog.String("model", id), slog.Any("err", err))
				return weightsResult{Reason: config.WeightsReasonSplitWeights}
			}
			s.log.Info("split weights digest attested by the serving runtime",
				slog.String("model", id), slog.String("digest", digest),
				slog.Int("parts", len(runtime.Parts)))
			return weightsResult{
				Digest: digest,
				Trust:  config.WeightsTrustRuntimeAttested,
				Parts:  runtime.Parts,
			}
		case runtime.Digest == "":
			// Verified, not split, and no digest: a malformed report. Nothing in
			// llm.ModelWeightsIntegrity's contract rules this out (only Split
			// guarantees an empty digest), so degrade to what src already said —
			// the pre-feature answer, rather than advertising a verifiable tier
			// with nothing behind it.
			return weightsResult{Reason: src.Reason}
		default:
			s.log.Info("weights digest attested by the serving runtime",
				slog.String("model", id), slog.String("digest", runtime.Digest),
				slog.String("artifact", runtime.Filename))
			return weightsResult{Digest: runtime.Digest, Trust: config.WeightsTrustRuntimeAttested}
		}
	case src.Unverifiable:
		// Remote/HTTP provider or image-route model — no local bytes to hash.
		return weightsResult{Reason: src.Reason}
	case len(src.Files) > 0:
		// The per-file digests come back too, because a MULTI-file declared set
		// has exactly the split set's problem: its digest is folded by us and
		// published by no repository, so corroborating the fold itself reported
		// `mismatch` against every honest multi-file operator. Empty for a
		// single file, where the digest already is the artifact's own.
		digest, parts, err := config.ComputeWeightsDigestParts(src.Root, src.Files)
		if err != nil {
			// Degrade, don't fail boot. The error carries the offending file
			// path (deployment config, not prompt/response content), so it is
			// safe to log under the non-retention invariant.
			s.log.Warn("weights digest unavailable; advertising unverifiable",
				slog.String("model", id), slog.String("err", err.Error()))
			return weightsResult{Reason: config.WeightsReasonHashFailed}
		}
		s.log.Info("weights digest", slog.String("model", id), slog.String("digest", digest))
		return weightsResult{Digest: digest, Trust: src.Trust, Parts: parts}
	default:
		// No files, no pin, not flagged unverifiable. WeightsSourceFor emits no
		// such source today — every one of its returns sets one of the three,
		// and the near miss (a provider:local id matching no model_path) exits
		// as Unverifiable/no_local_weights one rung above. Kept as the honest
		// answer for a future rung that forgets to, rather than falling into a
		// verifiable-looking zero value.
		return weightsResult{Reason: config.WeightsReasonNoLocalWeights}
	}
}

// weightsDigest returns the cached weights result for a model id from the
// startup snapshot. ok is false before the first ComputeWeightsDigests publish
// (the pre-feature window) or for an id absent from config (e.g. an
// upstream-discovered default_pricing model) — advertisedModels then advertises
// neither weights field for that model, which consumers read as "unknown".
func (s *Server) weightsDigest(id string) (weightsResult, bool) {
	src := s
	if s.weightsFrom != nil {
		src = s.weightsFrom
	}
	snap := src.weightsDigests.Load()
	if snap == nil {
		return weightsResult{}, false
	}
	wr, ok := (*snap)[id]
	return wr, ok
}

// AttestedModels is the catalog the TEE minter hashes into
// report_data[32:64]: advertisedModels mapped entry for entry, so the signed
// list matches /v1/zs/details.
//
// The trust tier comes from the weights snapshot because advertisedModels
// leaves weights_digest_trust empty; only ?expand=digest fills it. node_supervised, runtime_attested and
// operator_declared map to Measured, because in each the node or the runtime
// hashed the files; anything else with a digest maps to Declared. The finer
// tier is on /v1/zs/details, which the node's key signs and the quote does not.
//
// The snapshot is read twice, once inside advertisedModels for the digest
// and once here for the tier, so a publish between the two can pair an old
// digest with a new tier. The Trigger after every publish re-mints with a
// consistent pair.
//
// Called on every mint and on every catalog poll (15 s).
func (s *Server) AttestedModels(ctx context.Context) []inject.ModelEntry {
	advertised := s.advertisedModels(ctx)
	out := make([]inject.ModelEntry, 0, len(advertised))
	for _, m := range advertised {
		wr, _ := s.weightsDigest(m.ID)
		out = append(out, inject.ModelEntry{
			ModelID:       m.ID,
			Source:        m.Source,
			WeightsDigest: m.WeightsDigest,
			State:         attestedWeightsState(m, wr.Trust),
		})
	}
	return out
}

// attestedWeightsState maps one advertised model, plus the trust tier from the
// weights snapshot, onto the wire state.
//
// trust is passed in rather than read off m because the bare advertised entry
// does not carry it; see AttestedModels. An id missing from the snapshot has
// trust "" and an empty digest, so the first branch returns before trust is
// read.
//
// Measured is the strongest claim the node signs, so only the three tiers
// listed get it. Any other tier beside a digest, including an empty one or
// one added later, signs as Declared.
//
// The digest decides Unverifiable, not weights_unverifiable: attest.HApp
// refuses an entry whose state and digest disagree, and one refused entry
// stops every mint. weightsResult.unverifiable() keeps the two fields in step
// today; keying on the digest keeps this function correct if that changes.
func attestedWeightsState(m inject.OperatorDetailsModel, trust string) inject.WeightsState {
	if m.WeightsDigest == "" {
		return inject.WeightsUnverifiable
	}
	switch trust {
	case config.WeightsTrustNodeSupervised, config.WeightsTrustRuntimeAttested,
		config.WeightsTrustOperatorDeclared:
		return inject.WeightsMeasured
	default:
		return inject.WeightsDeclared
	}
}
