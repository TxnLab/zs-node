/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/inject"

	dstackdeploy "github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/releaserecord"
)

// DstackSocket is where the dstack guest agent listens inside a CVM.
//
// A constant rather than a config knob on purpose. The path is fixed
// by the platform, and the compose file — which is the artifact hashed
// into RTMR3 — is what bind-mounts it, so an operator who needs a
// different path on the host binds it to this one there. A YAML knob
// would move that decision OUT of the measurement.
const DstackSocket = "/var/run/dstack.sock"

// dstackMaxBody bounds every guest-agent read. The quote is ~5 KB and
// the event log a few more; 8 MiB is far past anything legitimate and
// stops a wedged agent from exhausting node memory.
const dstackMaxBody = 8 << 20

// dstackCallTimeout bounds one guest-agent request. Local unix-socket
// IPC — if it has not answered in 30s the agent is wedged, and the
// refresher's retry cadence is the right place to wait, not this call.
const dstackCallTimeout = 30 * time.Second

// AuxInputs are what this node commits to in the upper half of
// report_data (proto 9.9). A struct, not two positional arguments:
// NewDstackProvider already takes operatorID as a uint64, and a second
// positional uint64 could be passed in the wrong order.
type AuxInputs struct {
	// NodeID is this node's on-chain id. It enters the aux binding as be64,
	// so a node cannot present a sibling node's bundle.
	NodeID uint64

	// Models returns the catalog to attest. It is called on every mint and
	// every catalog poll, because the catalog and weights digests change
	// after boot. Server.AttestedModels is the production implementation.
	//
	// A nil Models, or a nil return, attests an empty catalog:
	// HApp(nil) == attest.HAppPending() and the bundle publishes no
	// app_models. Verification still passes.
	Models func() []inject.ModelEntry
}

// nonceHex renders the echoed challenge, empty for an unchallenged mint.
// Not 64 zeros: those hash the same as no nonce, but would read as the
// answer to a challenge nobody sent.
func nonceHex(nonce *[32]byte) string {
	if nonce == nil {
		return ""
	}
	return hex.EncodeToString(nonce[:])
}

// attestedModels calls aux.Models, treating a nil func as an empty catalog.
func (p *DstackProvider) attestedModels() []inject.ModelEntry {
	if p.aux.Models == nil {
		return nil
	}
	return p.aux.Models()
}

// CatalogChanged implements CatalogWatcher. It compares H_app and H_upstream
// of what a mint would attest now with those of the bundle.
//
// The upstream block is compared because the quote signs it. A re-appraisal
// that admits other enclaves, or a lease that ends, would otherwise leave the
// signed block naming a set this node no longer seals to until the next key
// rotation. H_upstream leaves out the block's timestamps, so a re-appraisal
// that changes nothing mints nothing.
//
// A live value that cannot be hashed reports true. The mint then fails on the
// same value, the refresher logs the error and retries every failureRetryBase,
// and catalogRemintDue stops polling while the failure stands. Reporting
// false would keep the old bundle with nothing logged until the next key
// rotation.
func (p *DstackProvider) CatalogChanged(b inject.TEEEvidenceBundle) bool {
	return hashChanged(attest.HApp, p.attestedModels(), b.AppModels) ||
		hashChanged(attest.HUpstream, p.upstreamAttestation(), b.UpstreamAttestation)
}

func hashChanged[T any](hash func(T) ([32]byte, error), live, signed T) bool {
	l, lerr := hash(live)
	s, serr := hash(signed)
	return lerr != nil || serr != nil || l != s
}

// DstackProvider mints TEE evidence inside a dstack-managed Intel TDX
// CVM (Phala Cloud and self-hosted dstack alike) by asking the guest
// agent for a quote over its unix socket.
//
// CPU-only: it produces no GPUEAT and contacts no NVIDIA remote
// attestation service. What it adds instead is EventLog — dstack
// extends RTMR3 with a runtime measurement log rather than publishing
// the measurements directly, so recovering the CVM's compose and OS
// image identity is a replay a verifier performs, not a field it
// reads.
type DstackProvider struct {
	boundKey   func() string
	operatorID uint64
	aux        AuxInputs
	refresh    time.Duration
	posture    *inject.TEEPosture
	// upstreamFn reports the node's CURRENT upstream-attestation
	// pointers, or nil when the node verifies no upstream. A function
	// rather than a value because the lease behind it moves — see the
	// call site in Refresh.
	upstreamFn func() *inject.UpstreamAttestation

	socket string
	http   *http.Client
	now    func() time.Time

	// collateral may be nil, in which case bundles carry none and
	// every verifier fetches its own — the pre-feature behavior.
	collateral *collateralFetcher

	// releaseRecords may be nil, in which case bundles carry no record
	// and only a payer whose own list names this release accepts it.
	releaseRecords *releaseRecords
}

// NewDstackProvider returns a provider that binds each minted bundle
// to whatever boundKey reports at mint time. refreshInterval is what
// the bundle advertises as RefreshSeconds; zero falls back to an hour.
// posture may be nil, in which case the bundle carries none.
//
// Panics if boundKey is nil — a wiring bug, not a runtime condition.
// An empty *return* from boundKey is the runtime case, handled in
// Refresh: evidence bound to no key would hash to a digest with no key
// in the input, which a relying proxy could accept as internally
// consistent, so Refresh fails with ErrNoBoundKey rather than minting
// it.
// pccsURL is where the Intel collateral riding each bundle is fetched
// from; empty means DefaultPCCSURL.
// aux carries the 9.9 model-set commitment; see AuxInputs.
func NewDstackProvider(boundKey func() string, operatorID uint64, aux AuxInputs, refreshInterval time.Duration, posture *inject.TEEPosture, pccsURL string, upstreamFn func() *inject.UpstreamAttestation) *DstackProvider {
	if boundKey == nil {
		panic("tee.NewDstackProvider: boundKey must not be nil")
	}
	if refreshInterval <= 0 {
		refreshInterval = time.Hour
	}
	socket := DstackSocket
	return &DstackProvider{
		boundKey:   boundKey,
		operatorID: operatorID,
		aux:        aux,
		refresh:    refreshInterval,
		posture:    posture,
		upstreamFn: upstreamFn,
		socket:     socket,
		http:       dstackHTTPClient(socket),
		now:        time.Now,
		collateral: newCollateralFetcher(pccsURL),

		releaseRecords: newReleaseRecords(releaserecord.GitHub()),
	}
}

// useSocket points the provider at a different guest-agent socket.
// TESTS ONLY — in production the path is fixed by the platform, and a
// config knob would move it out of the measurement (see DstackSocket).
//
// It sets the client as well as the path deliberately: the dialer is
// built from the socket at construction, so a test that assigned the
// field alone would keep dialing the old path and pass or fail for a
// reason unrelated to what it meant to check.
func (p *DstackProvider) useSocket(path string) {
	p.socket = path
	p.http = dstackHTTPClient(path)
}

// usePCCS points the collateral fetcher at a stub, or disables it when
// url is empty. TESTS ONLY, and it is spelled as an explicit call
// rather than left to a zero value so a test that omits it is one grep
// away: the production constructor always installs a fetcher against a
// real PCCS, so a Refresh test that forgot this would reach the public
// internet and pass or fail on somebody else's uptime.
func (p *DstackProvider) usePCCS(url string) {
	if url == "" {
		p.collateral = nil
		return
	}
	p.collateral = newCollateralFetcher(url)
}

// Mode returns config.TEEModeDstackTDX.
func (p *DstackProvider) Mode() string { return config.TEEModeDstackTDX }

// BoundKey reports the ephemeral recipient the next Refresh would bind
// to, or "" when the node currently holds none.
func (p *DstackProvider) BoundKey() string { return p.boundKey() }

// CheckAvailable probes the guest agent at startup so a misprovisioned
// host fails LOUDLY instead of degrading to something weaker.
//
// It exists because the two likeliest first-run failures are both
// quiet. The socket is not injected by dstack — the compose must
// bind-mount it — so a compose defect leaves every mint failing with a
// dial error the refresher swallows as a normal retry, and the node
// runs advertising a TEE it cannot evidence. And an agent answering on
// a path that returns no compose_hash is one whose quotes nothing can
// be checked against.
//
// The caller treats a failure here as fatal. That is the whole value:
// the refresher's WarmUp only warns, by design, because a transient
// mint failure must not down a node — but "you did not mount the
// socket" is not transient.
func (p *DstackProvider) CheckAvailable(ctx context.Context) error {
	if _, err := os.Stat(p.socket); err != nil {
		return fmt.Errorf("dstack guest-agent socket %s is absent: %w — "+
			"dstack does not inject it, so the compose must carry "+
			"`- %s:%s` under the service's volumes",
			p.socket, err, DstackSocket, DstackSocket)
	}
	// THE GATE IS /Info, NOT /v1/Version — and the difference cost a
	// deployment, so it is worth stating rather than rediscovering.
	//
	// This used to require `GET /v1/Version` to answer 200, reasoning
	// that a 404 meant an agent on the frozen v0 surface, which "derives
	// different key material". That rationale does not apply to THIS
	// provider: it never asks the agent to derive anything. It calls
	// exactly two endpoints, /Info and /GetQuote, both UNVERSIONED, and
	// both answer on agents that 404 /v1/Version — dstack-0.5.9 on Phala
	// is one, and it is where this package's own testdata fixtures came
	// from. The node's sealing key is its own ephemeral age key; nothing
	// on the guest agent produces it.
	//
	// So the check gated on a surface the provider does not use and
	// refused a host it can serve perfectly well, and because
	// CheckAvailable is fatal that was a boot loop rather than a
	// degradation. Probe what you depend on: /Info answering with a
	// compose_hash proves the socket is mounted, the agent is live, and
	// its quotes will be checkable — every reason this function exists.
	info, err := p.Info(ctx)
	if err != nil {
		return err
	}
	if info.ComposeHash == "" {
		return fmt.Errorf("dstack guest agent reports an empty compose_hash — " +
			"nothing would identify the image this node runs, so no verifier could " +
			"check a quote it mints")
	}
	// A WARN, not a refusal — Refresh's godoc has why the node keeps
	// minting without the preimage. It is here rather than in Refresh
	// so the operator gets one line at boot instead of the same line
	// every refresh interval for the life of the process.
	//
	// THE CONSEQUENCE IS DELIBERATELY NOT PHRASED AS A FALLBACK. It
	// used to say a verifier "falls back to a hand-blessed allowlist",
	// which is true of today's proxy and false of everything else:
	// proto/SPEC.md §3e says an absent preimage is never a pass, the
	// browser client has no hash allowlist at all and so cannot verify
	// such a node under any configuration, and the allowlist is on its
	// way to being an escape hatch rather than the mechanism. An
	// operator told "there is a fallback" reads this as cosmetic and
	// ships a node that silently cannot be verified by payers.
	doc, decodeErr := info.AppCompose()
	switch {
	case decodeErr != nil:
		// A different operator action from the case below, which is
		// why the two do not share a message: nothing about the
		// deployment is wrong, this build cannot read a shape dstack
		// now emits.
		slog.Warn("dstack guest agent published a tcb_info this build cannot decode",
			"err", decodeErr,
			"remedy", "this is a zs-node bug, not a deployment error — report it; "+
				"the guest agent's tcb_info shape has changed",
			"consequence", "evidence carries no compose document, so payers cannot "+
				"check WHAT this CVM runs")
	case doc == "":
		slog.Warn("dstack guest agent publishes no tcb_info.app_compose",
			"remedy", "upgrade the guest agent — dstack 0.5.9 publishes it; deploy "+
				"with an explicit --image rather than letting the CLI choose",
			"consequence", "evidence carries no compose document, so payers cannot "+
				"check WHAT this CVM runs, and no payer counts it as TEE-attested or sends "+
				"it TEE-required traffic; requests that do not require TEE still route")
	default:
		if err := refuseUnattestableEngineConfig(doc); err != nil {
			return err
		}
		warnIfNotReleaseCompose(doc)
	}
	return nil
}

// refuseUnattestableEngineConfig fails the boot when the measured engine-config
// span declares a setting that changes what the model produces.
//
// IT REFUSES WHERE warnIfNotReleaseCompose ONLY WARNS, and the difference is
// not severity — it is that the two describe different situations. A skeleton
// mismatch has legitimate readings: a fleet mid-rollout has two valid skeletons
// in flight, and a payer may add an unpublished build to its own release
// lists. An adapter or a replaced chat template has
// no such reading. The engine config span is lifted out of the skeleton so an
// operator can SIZE the runtime for their hardware, and these keys are the ones
// that reach past sizing into behaviour while the weights digest keeps
// reporting a byte-perfect match against HuggingFace.
//
// THIS CHECK PROTECTS THE OPERATOR, NOT THE PAYER — say so plainly, because the
// reverse assumption is how it would end up being the only copy. An operator
// running a patched binary simply does not run this. The enforcement that binds
// a payer is attest.ComposePolicy's ViolationEngineConfigKey, evaluated against
// the measured document on the payer's own machine. Both call the SAME
// attest.EngineConfigViolations, so the node's boot failure and the payer's
// refusal cannot disagree about what is forbidden — which is the whole reason
// the rule lives in the protocol module rather than here.
//
// Deliberately not gated on tee.dataflow: the span exists only on a shape that
// runs an engine, and a rule that is unconditional here cannot be reached by a
// dataflow value someone sets wrong.
func refuseUnattestableEngineConfig(appCompose string) error {
	var ac attest.AppCompose
	if err := json.Unmarshal([]byte(appCompose), &ac); err != nil || ac.DockerCompose == "" {
		// The absent-document case is warnIfNotReleaseCompose's to report; a
		// document that is not there declares no engine config either.
		return nil
	}

	forbidden := attest.EngineConfigViolations(ac.DockerCompose)
	if len(forbidden) == 0 {
		return nil
	}
	return fmt.Errorf(
		"this CVM's measured engine config declares %s, which change what the model "+
			"produces rather than how fast it produces it — the weights digest cannot "+
			"see them, so the node would advertise attested weights while serving "+
			"something the attestation never covered. Remove %[1]s from the "+
			"`%[2]s` block and redeploy. Only %[3]s are refused; every other engine "+
			"setting is unrestricted. Note the check is a plain text match, so the "+
			"words are refused even inside a comment. Payers enforce this too, so a "+
			"node that started anyway would not be routed to",
		strings.Join(quoteAll(forbidden), " and "),
		attest.ComposeEngineConfigKey,
		strings.Join(quoteAll(attest.EngineConfigForbiddenKeys()), " and "))
}

// quoteAll renders a key list for the message above. Small enough to inline and
// kept out because the message reads it twice.
func quoteAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, strconv.Quote(s))
	}
	return out
}

// warnIfNotReleaseCompose reports at boot that this CVM's measured compose is
// not one payers recognize.
//
// THIS IS THE ONLY CHANNEL THE FAILURE HAS. A compose edited outside the two
// lifted spans — and a reflowed comment is such an edit — deploys cleanly,
// mints a quote that verifies, and is then refused by every payer running the
// release match. Nothing on the operator's side observes that: there is no
// error, no rejected request, just an absence of traffic. The node is the only
// party that holds both the deployed document and the release value, so it is
// the only party that can say so.
//
// It WARNS and never fails the boot. A payer may add an unpublished build to
// its own release lists, and a fleet mid-rollout legitimately has two valid
// skeletons in flight; refusing to start would break both.
//
// The comparison is against the CONSTANT, never against a digest recomputed
// from the embedded bytes. Recomputing would make the check self-consistent
// and therefore vacuous — an edit to the embedded compose would move both
// sides together and this would report clean while payers refuse.
func warnIfNotReleaseCompose(appCompose string) {
	// app_compose is dstack's app-compose.json; the compose YAML is one field
	// inside it. Comparing the wrapper would fail on every node.
	var ac attest.AppCompose
	if err := json.Unmarshal([]byte(appCompose), &ac); err != nil || ac.DockerCompose == "" {
		slog.Warn("this CVM's measured app-compose carries no docker_compose_file",
			"remedy", "redeploy from `zs-node tee compose`",
			"consequence", "payers cannot check WHAT this CVM runs, so those enforcing "+
				"the release match will not route to it")
		return
	}

	skeleton, imageRef, err := attest.ExtractComposeSkeleton(ac.DockerCompose)
	if err != nil {
		slog.Warn("this CVM's measured compose does not yield a skeleton",
			"err", err,
			"remedy", "redeploy from `zs-node tee compose`",
			"consequence", "no verifier can match this deployment against a published "+
				"release, so payers enforcing the release match will not route to it")
		return
	}

	// Against the SET of published shapes, not one constant. There are two
	// documents — the single-service CPU shape and the three-service
	// sealed_local one — and comparing a GPU node against the CPU digest would
	// warn on every boot that a perfectly routable node is not the published
	// release. That is worse than saying nothing: this warning is the only
	// channel the real failure has, so teaching operators to ignore it costs
	// them the message that matters.
	if got := attest.ComposeSkeletonDigest(skeleton); !dstackdeploy.IsReleaseSkeletonDigest(got) {
		slog.Warn("this CVM's measured compose is not a published release",
			"skeleton_digest", got,
			"published_digests", dstackdeploy.ReleaseSkeletonDigests(),
			"remedy", "the compose was edited outside the `image:` line and the "+
				"NODE_CONFIG_YAML block — a comment counts. Re-emit with "+
				"`zs-node tee compose --force` (add `--gpu` for the sealed_local "+
				"shape), re-apply your identifiers, and redeploy",
			"consequence", "payers enforcing the release match refuse this node and "+
				"report nothing to you; the only symptom is an absence of traffic")
		return
	}

	// THE IMAGE IS THE SECOND HALF OF THE PAYER'S CHECK, and it is checked
	// separately from the skeleton because the two move on different cadences
	// — a binary-only release yields a new image digest and an unchanged
	// skeleton. Watching only the skeleton would leave a compose pinning a
	// tag, a per-architecture digest, or a foreign repository booting in
	// complete silence while being refused by every payer, which is the same
	// failure this whole check exists to report.
	switch {
	case dstackdeploy.IsPlaceholderRef(imageRef):
		slog.Warn("this CVM's measured compose still carries the unfilled image placeholder",
			"image", imageRef,
			"remedy", "re-emit with `zs-node tee compose --force`, which resolves the "+
				"release digest for you",
			"consequence", "the image reference is on no verifier's release list")
	case !dstackdeploy.IsDigestPinnedRef(imageRef):
		slog.Warn("this CVM's measured compose does not pin its image by digest",
			"image", imageRef,
			"remedy", "re-emit with `zs-node tee compose --force`",
			"consequence", "a tag lets the image change under an unchanged measurement, "+
				"so no verifier will accept it")
	case !dstackdeploy.IsReleaseImageRef(imageRef):
		slog.Warn("this CVM runs an image that is not a published zs-node release",
			"image", imageRef,
			"expected_repository", dstackdeploy.ImageRepository,
			"remedy", "re-emit with `zs-node tee compose --force`, unless you also "+
				"control the verifier that has to accept this image",
			"consequence", "payers enforcing the release match refuse this node")
	}
}

// DstackInfo is the subset of the guest agent's /Info response the
// node reads. Decoded loosely: a field dstack adds later must not
// break the decode.
//
// Note what is NOT done with ComposeHash: it is never published on the
// evidence bundle. A verifier recovers it by replaying EventLog
// against the quote's RTMR3, and self-reporting it alongside would
// invite reading the report instead of doing the replay. It is read
// here only to answer "is this agent functional at startup".
//
// TCBInfo is the opposite case and the distinction is the whole reason
// both can sit on one struct: what rides out of it is the compose
// PREIMAGE, which a verifier hashes and refuses unless the digest
// equals the measured compose-hash. Publishing a value a verifier must
// not trust invites skipping the check; publishing bytes whose only
// power is to be hash-checked does not.
type DstackInfo struct {
	AppID       string `json:"app_id"`
	InstanceID  string `json:"instance_id"`
	ComposeHash string `json:"compose_hash"`
	OSImageHash string `json:"os_image_hash"`
	AppName     string `json:"app_name"`

	// TCBInfo is itself a JSON document carried as a string — see
	// AppCompose, which digs the second level out of it.
	TCBInfo string `json:"tcb_info"`
}

// dstackTCBInfo is the sliver of /Info's tcb_info the node reads. It
// arrives as a STRING containing JSON, so decoding it is a second
// Unmarshal rather than a nested struct.
type dstackTCBInfo struct {
	AppCompose string `json:"app_compose"`
}

// AppCompose returns the app-compose.json document dstack measured, or
// "" when this agent does not publish one.
//
// No absence is an error, deliberately: the caller's decision is
// "publish the preimage or don't", and nothing here should stop a node
// minting evidence. Every verifier-side consequence of a missing
// preimage is the verifier's to enforce, and a node that could not read
// its own compose must not be able to make that failure look like a
// check somebody skipped.
//
// The returned error separates the two absences, which need DIFFERENT
// operator actions and would otherwise share one message: nil means
// "this agent does not publish the document" (upgrade the guest agent),
// non-nil means "it published a tcb_info this build cannot decode"
// (dstack changed the shape — a node bug, not a deployment one). Ignore
// it wherever only the document matters.
func (i DstackInfo) AppCompose() (string, error) {
	if strings.TrimSpace(i.TCBInfo) == "" {
		return "", nil
	}
	var tcb dstackTCBInfo
	if err := json.Unmarshal([]byte(i.TCBInfo), &tcb); err != nil {
		return "", fmt.Errorf("decode tcb_info: %w", err)
	}
	return tcb.AppCompose, nil
}

// Info fetches the guest agent's /Info.
func (p *DstackProvider) Info(ctx context.Context) (DstackInfo, error) {
	code, raw, err := p.call(ctx, http.MethodGet, "/Info", nil)
	if err != nil {
		return DstackInfo{}, fmt.Errorf("dstack GET /Info: %w", err)
	}
	if code != http.StatusOK {
		return DstackInfo{}, fmt.Errorf("dstack GET /Info returned %d: %s", code, truncateForError(raw))
	}
	var info DstackInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return DstackInfo{}, fmt.Errorf("dstack /Info decode: %w", err)
	}
	return info, nil
}

// dstackQuoteResp is the guest agent's /GetQuote response. The quote
// is hex (sometimes 0x-prefixed) and the event log is a JSON array
// carried as a string.
type dstackQuoteResp struct {
	Quote      string `json:"quote"`
	EventLog   string `json:"event_log"`
	ReportData string `json:"report_data"`
}

// Refresh mints a fresh bundle: it asks the guest agent to embed the
// node's key-binding hash in a TDX quote, then publishes that quote
// alongside the runtime event log a verifier needs to interpret it.
//
// Before returning, it VERIFIES ITS OWN EVIDENCE — replaying the event
// log against the quote's RTMR3 with attest.VerifyEventLog, the same
// code the proxy runs. Failing here rather than publishing is the
// difference between an operator learning at startup and a node that
// looks healthy while every relying party silently drops it: a
// non-replaying bundle is rejected by design and nothing in the node's
// own logs would ever say so.
func (p *DstackProvider) Refresh(ctx context.Context) (inject.TEEEvidenceBundle, error) {
	return p.mint(ctx, nil)
}

// RefreshWithNonce mints a bundle whose aux binding hashes the caller's
// nonce. Evidence already binds a key rotated every ~20 minutes, so replay
// is bounded without a nonce; a nonce proves the quote was minted after the
// caller chose it.
//
// Refresher.MintWithNonce is the only caller, and does not cache the
// result; see there.
func (p *DstackProvider) RefreshWithNonce(ctx context.Context, nonce *[32]byte) (inject.TEEEvidenceBundle, error) {
	return p.mint(ctx, nonce)
}

func (p *DstackProvider) mint(ctx context.Context, nonce *[32]byte) (inject.TEEEvidenceBundle, error) {
	key := p.boundKey()
	if key == "" {
		return inject.TEEEvidenceBundle{}, ErrNoBoundKey
	}

	// The node sends all 64 bytes: key binding, then aux binding. Before
	// 9.9 it sent 32 and dstack's pad64 zero-filled the rest, which every
	// 9.9 verifier now refuses. The guest agent signs the 64 bytes as given
	// (dstack source at v0.5.9 and master; confirmed on tdx.small). If it
	// hashed them, REPORTDATA would hold hash(key‖aux) and every verifier's
	// direct comparison would fail.
	binding := ReportData(key, p.operatorID)
	models := p.attestedModels()
	hApp, err := attest.HApp(models)
	if err != nil {
		// A catalog HApp refuses is a node bug. Every verifier would refuse
		// the bundle as happ_preimage_invalid, so fail the mint and let the
		// refresher log it each cycle.
		return inject.TEEEvidenceBundle{}, fmt.Errorf(
			"cannot measure the model set this node serves: %w — the aux binding would "+
				"commit to a catalog no verifier can reproduce", err)
	}
	// Hash and publish one value: a posture published that differs from the
	// one hashed is an aux_binding_mismatch at every verifier.
	posture := p.posture
	hPosture, err := attest.HPosture(posture)
	if err != nil {
		return inject.TEEEvidenceBundle{}, fmt.Errorf(
			"cannot measure this node's posture: %w — the aux binding would commit to a "+
				"posture no verifier can reproduce", err)
	}
	// Read once per mint, for the same reason, and never captured at
	// construction: the lease is re-appraised on its own cadence and can be
	// revoked, and its enclaves and carve_outs change with the upstream's
	// deployment. A boot snapshot would go on advertising the concessions of
	// a gateway that is no longer there.
	upstream := p.upstreamAttestation()
	hUpstream, err := attest.HUpstream(upstream)
	if err != nil {
		return inject.TEEEvidenceBundle{}, fmt.Errorf(
			"cannot measure this node's upstream attestation: %w — the aux binding would "+
				"commit to a block no verifier can reproduce", err)
	}
	aux := attest.AuxBinding(p.aux.NodeID, hApp, hPosture, hUpstream, nonce)
	reportData := make([]byte, 0, 64)
	reportData = append(reportData, binding...)
	reportData = append(reportData, aux[:]...)

	code, raw, err := p.call(ctx, http.MethodPost, "/GetQuote", map[string]string{
		"report_data": hex.EncodeToString(reportData),
	})
	if err != nil {
		return inject.TEEEvidenceBundle{}, fmt.Errorf("dstack POST /GetQuote: %w", err)
	}
	if code != http.StatusOK {
		return inject.TEEEvidenceBundle{}, fmt.Errorf("dstack POST /GetQuote returned %d: %s", code, truncateForError(raw))
	}

	var q dstackQuoteResp
	if err := json.Unmarshal(raw, &q); err != nil {
		return inject.TEEEvidenceBundle{}, fmt.Errorf("dstack /GetQuote decode: %w", err)
	}
	quote, err := hex.DecodeString(strings.TrimPrefix(q.Quote, "0x"))
	if err != nil {
		return inject.TEEEvidenceBundle{}, fmt.Errorf("dstack quote is not hex: %w", err)
	}
	if q.EventLog == "" {
		return inject.TEEEvidenceBundle{}, fmt.Errorf(
			"dstack returned a quote with no event log — without it no verifier can " +
				"recompute which image this CVM runs, so the quote proves nothing about " +
				"the software holding the sealing key")
	}

	// Compare both halves of the quote's report_data with the bytes sent.
	// An agent that packed or hashed the field would otherwise produce
	// evidence every verifier refuses with nothing in this node's log.
	// VerifyAux is not called here: `models` feeds both HApp and AppModels
	// from one read, so it would recompute the value just compared. The
	// proxy and client call it.
	halves, err := attest.SplitReportData(quote)
	if errors.Is(err, attest.ErrAuxBindingAbsent) {
		return inject.TEEEvidenceBundle{}, fmt.Errorf(
			"dstack quote's report_data upper half is zero: %w — we sent 64 bytes with a "+
				"populated upper half, so the agent did not sign them verbatim", err)
	}
	if err != nil {
		return inject.TEEEvidenceBundle{}, fmt.Errorf("dstack quote's report_data is not usable: %w", err)
	}
	if !bytes.Equal(halves.KeyBinding[:], binding) {
		return inject.TEEEvidenceBundle{}, fmt.Errorf(
			"dstack quote's report_data does not echo the key binding we asked for "+
				"(got %x, want %x)", halves.KeyBinding, binding)
	}
	if halves.AuxBinding != aux {
		return inject.TEEEvidenceBundle{}, fmt.Errorf(
			"dstack quote's report_data does not echo the aux binding we asked for "+
				"(got %x, want %x) — the upper half is the model-set commitment, so "+
				"publishing this would advertise a catalog the hardware did not sign",
			halves.AuxBinding, aux)
	}

	measurements, err := attest.VerifyEventLog(q.EventLog, quote)
	if err != nil {
		return inject.TEEEvidenceBundle{}, fmt.Errorf(
			"minted evidence does not verify against itself: %w — publishing it would "+
				"advertise a TEE every relying party rejects", err)
	}

	// The compose preimage, fetched fresh rather than cached from
	// CheckAvailable. It cannot change without the container restarting
	// — an in-place update is a new process — so a cache would be
	// correct; it would also be mutable state guarding one local
	// unix-socket GET per refresh interval, which buys nothing.
	//
	// A read failure here is NOT fatal. /Info answered at startup or
	// CheckAvailable would have refused the boot, so this is a
	// transient the refresher's cadence already handles, and a node
	// that stops minting evidence entirely is strictly worse for the
	// payer than one whose evidence a content-checking verifier
	// declines. Same reasoning for an agent that publishes no
	// tcb_info.app_compose at all: it degrades to the pre-feature
	// state — evidence a verifier can anchor to hardware but not read
	// the workload out of.
	//
	// Note this is a degradation, NOT a fallback the node may rely on:
	// proto/SPEC.md §3e says an absent preimage is never a pass, and a
	// browser client has no compose-hash allowlist to fall back to.
	// CheckAvailable's WARN says so to the operator.
	appCompose := ""
	if info, ierr := p.Info(ctx); ierr != nil {
		// Canceled means the caller left: a challenged mint whose caller hung
		// up after /GetQuote, whose result would be thrown away. A deadline
		// is not the same thing. The refresher gives every mint one, and a
		// hung /Info runs into it, which is the wedged agent the WARN below
		// is for; that mint must still publish.
		if cerr := ctx.Err(); errors.Is(cerr, context.Canceled) {
			return inject.TEEEvidenceBundle{}, cerr
		}
		// LOG IT. This is the branch that can actually fire on a
		// supported deployment — dstack-0.5.9 does publish
		// tcb_info.app_compose, so the boot WARN below covers a case
		// this platform does not produce, while a wedged or restarted
		// guest agent silently drops the preimage from every mint
		// forever. /v1/zs/attestation keeps answering 200 with
		// valid-looking evidence, so without this line the node's logs
		// would say nothing at all about why payers stopped routing.
		slog.Warn("dstack /Info failed during evidence mint; publishing without the compose preimage",
			"err", ierr,
			"consequence", "a verifier cannot check WHAT this CVM runs until the "+
				"next successful refresh")
	} else {
		// The decode error is CheckAvailable's to report, once at boot,
		// with the remedy attached; repeating it every refresh would
		// bury the transient above it.
		appCompose, _ = info.AppCompose()
	}

	// SELF-VERIFY THE PREIMAGE, exactly as the event log above is
	// self-verified, and for the same reason: every relying party runs
	// this comparison, so a node that ships a document disagreeing with
	// its own measurement has published evidence that fails everywhere
	// while nothing in its logs says why.
	//
	// It is a real check, not a tautology — the two values come from
	// different places. The digest is recovered by REPLAYING the event
	// log against the RTMR3 the hardware signed; the document comes
	// from the agent's /Info. A guest agent describing a different
	// deployment than the quote it just minted is caught here.
	//
	// Absent is not a mismatch and must not be treated as one: an empty
	// document still hashes to a well-formed digest, so folding the two
	// cases together would turn "this agent does not publish the
	// preimage" into a refusal to mint.
	if appCompose != "" {
		err := attest.VerifyComposeHash(appCompose, measurements)
		switch {
		case err == nil:

		case errors.Is(err, attest.ErrNoComposeHash):
			// THE OTHER SIDE'S ABSENCE, and it must not be reported as
			// a mismatch. VerifyEventLog does not require a
			// compose-hash runtime event — RuntimeMeasurements simply
			// omits a name that is not there — so a log that replays
			// perfectly but carries no such event lands here. Folding
			// it into the refusal below blamed the document for the
			// log's gap AND took the node permanently off the network:
			// CheckAvailable gates on /Info's self-reported
			// compose_hash, never the log, so boot would pass while
			// every mint failed and /v1/zs/attestation served 503
			// forever.
			//
			// Drop the document instead. There is nothing to anchor it
			// to, and an unanchored preimage is exactly what a verifier
			// must not read.
			slog.Warn("event log replayed but carried no compose-hash; publishing without the compose preimage",
				"consequence", "payers cannot check WHAT this CVM runs; the quote and "+
					"event log are unaffected")
			appCompose = ""

		default:
			// FATAL, and deliberately not the softer "drop the document
			// and mint anyway" this function takes for every ABSENCE.
			// The two are different conditions. An absence is a
			// capability gap — some agent does not publish the
			// document, and degrading keeps a working node routable. A
			// mismatch is an impossibility: dstack computes
			// compose_hash AS sha256(app_compose), so the two can only
			// disagree if the agent is lying or broken, and there is no
			// third reading in which this node is healthy. Refusing is
			// what makes the operator find out — a 503 they can see,
			// rather than a silent demotion by every payer.
			return inject.TEEEvidenceBundle{}, fmt.Errorf(
				"the guest agent's app_compose does not hash to the compose-hash this "+
					"quote measured: %w — publishing them together would advertise a "+
					"document that describes some other deployment", err)
		}
	}

	// Checked before the two fetches below, which WARN on failure; a caller
	// that hung up would otherwise produce that WARN for a bundle nobody
	// reads. Canceled only, for the reason given at the /Info check above.
	if cerr := ctx.Err(); errors.Is(cerr, context.Canceled) {
		return inject.TEEEvidenceBundle{}, cerr
	}

	return inject.TEEEvidenceBundle{
		Mode:       config.TEEModeDstackTDX,
		CPUReport:  base64.StdEncoding.EncodeToString(quote),
		EventLog:   q.EventLog,
		AppCompose: appCompose,
		// Outside report_data: a payer believes the release workflow's
		// signature on it, not this node.
		ReleaseRecord: p.releaseRecordFor(ctx, appCompose),
		NodePubkey:    key,
		OperatorID:    p.operatorID,
		ReportData:    base64.StdEncoding.EncodeToString(binding),
		// The entries HApp hashed, so a verifier can recompute the upper
		// half. node_id is not published: the verifier resolves it from
		// chain, so a sibling node's bundle does not verify.
		AppModels: models,
		// Echoed so a verifier can check it against the nonce it sent.
		Nonce:               nonceHex(nonce),
		Posture:             posture,
		Collateral:          p.collateralFor(ctx, quote),
		UpstreamAttestation: upstream,
		GeneratedAt:         p.now().UTC(),
		RefreshSeconds:      int(p.refresh.Seconds()),
	}, nil
}

// upstreamAttestation reports the current upstream pointers, or nil.
//
// A nil fn is the ordinary state of every node that verifies no upstream, so
// it is not an error. The fn itself may also return nil — a revoked or lapsed
// lease has nothing true to publish, and publishing the last good verdict
// would advertise evidence the node has stopped being able to produce.
func (p *DstackProvider) upstreamAttestation() *inject.UpstreamAttestation {
	if p.upstreamFn == nil {
		return nil
	}
	return p.upstreamFn()
}

// collateralFor fetches the Intel collateral for this quote's platform,
// or returns nil.
//
// NEVER FATAL, which is the opposite of how the compose-hash mismatch
// above is handled, and the two differ for a reason worth keeping
// straight. A mismatch there is an impossibility that makes the whole
// bundle wrong; a missing collateral set is a document a verifier can
// obtain for itself and, by design, prefers to. So a PCCS outage must
// cost the bundle its collateral and nothing else — refusing to mint
// would take a healthy node off the network over a third party's
// availability, and would do it on the one path where the alternative
// is simply the pre-feature behavior.
//
// It is logged at WARN because the reverse is the silent failure: the
// bundle keeps serving 200 and looks complete, so without a line here
// an operator whose egress blocks the PCCS has no way to learn that the
// resilience this feature exists to provide is not in force.
func (p *DstackProvider) collateralFor(ctx context.Context, quote []byte) *inject.TEECollateral {
	if p.collateral == nil {
		return nil
	}
	c, err := p.collateral.For(ctx, quote)
	if err != nil {
		slog.Warn("could not fetch Intel collateral; publishing evidence without it",
			"err", err,
			"consequence", "verifiers must reach a PCCS themselves, and cannot verify "+
				"this node at all while one is unreachable to them")
		return nil
	}
	return c
}

// call issues one guest-agent request. A nil body makes it a GET. The
// status is returned alongside the body because several guest-agent
// answers make the status the whole signal (a 501 from /v1/AttestGpu
// on a CPU-only CVM, for instance).
func (p *DstackProvider) call(ctx context.Context, method, path string, body any) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, dstackCallTimeout)
	defer cancel()

	var (
		req *http.Request
		err error
	)
	if body == nil {
		req, err = http.NewRequestWithContext(ctx, method, "http://dstack"+path, nil)
	} else {
		var raw []byte
		if raw, err = json.Marshal(body); err != nil {
			return 0, nil, err
		}
		req, err = http.NewRequestWithContext(ctx, method, "http://dstack"+path, bytes.NewReader(raw))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	if err != nil {
		return 0, nil, err
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, dstackMaxBody))
	return resp.StatusCode, raw, err
}

// dstackHTTPClient dials the guest agent's unix socket for every
// request. Timeout stays 0 — per the project convention, deadlines
// come from the request context (see call).
func dstackHTTPClient(socket string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		},
	}
}

// truncateForError bounds guest-agent bytes quoted into an error.
// These are platform diagnostics, never prompt material, but an
// unbounded body in a log line is its own problem.
func truncateForError(b []byte) string {
	const max = 256
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
