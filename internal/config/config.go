/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/imageprice"
	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/pricing"
	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zs-node/internal/eviction"
	"github.com/TxnLab/zs-node/internal/favicon"
	"github.com/TxnLab/zs-node/internal/llm/comfyui/builtin"
	"github.com/TxnLab/zs-node/internal/nfd"
	"github.com/TxnLab/zs-node/internal/provenance"
	"github.com/TxnLab/zs-node/internal/tools/imagecommon"
	"github.com/TxnLab/zs-node/internal/tools/webread"
)

type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Chain    ChainConfig    `yaml:"chain"`
	Algod    algod.Config   `yaml:"algod"`
	Logging  LoggingConfig  `yaml:"logging"`
	Zs       HayaiConfig    `yaml:"zs"`
	LLM      LLMConfig      `yaml:"llm"`
	ImageLLM ImageLLMConfig `yaml:"image_llm"`
	TEE      TEEConfig      `yaml:"tee"`
	// Rails names a second rail the node serves; see RailsConfig.
	Rails RailsConfig `yaml:"rails,omitempty"`

	// solanaRail is the resolved config of rails.solana; see SolanaRail.
	solanaRail *Config
	// railView marks the config resolveRails builds for rails.solana, whose
	// node also serves Algorand.
	railView bool
	// ownSlots marks a rail view with a ticket cap of its own; see
	// SharesSlotPool.
	ownSlots bool

	// diags accumulates the operator-facing notices raised while loading and
	// validating this config. Load MUST NOT log them itself: it runs before the
	// caller has built a logger from Logging (main.go loads the config, then
	// newLogger), so anything emitted here would go to slog.Default() — the
	// built-in handler, which writes unstructured text to stderr with no
	// severity field, ignores logging.level entirely, and gets bucketed as
	// ERROR by any collector that classifies by stream. Deferring them lets the
	// daemon replay each one through the real logger at its true level. See
	// Diagnostics.
	//
	// Unexported so yaml round-tripping (Load's Unmarshal, init's emit) ignores
	// it and it can't be set from a config file.
	diags []Diagnostic
}

// Diagnostic is one operator-facing notice raised during Load, held until the
// caller has a configured logger to emit it through. Level is the severity the
// message would have been logged at.
type Diagnostic struct {
	Level slog.Level
	Msg   string
	Attrs []slog.Attr
}

// Diagnostics returns the notices raised while loading this config, in the
// order they were raised. The daemon replays them through the configured
// logger immediately after building it; other callers (the CLI subcommands)
// may ignore them, which is why Load stays silent rather than logging.
func (c *Config) Diagnostics() []Diagnostic { return c.diags }

// diag records an operator-facing notice for later replay. See Config.diags
// for why these are deferred rather than logged in place.
func (c *Config) diag(level slog.Level, msg string, attrs ...slog.Attr) {
	c.diags = append(c.diags, Diagnostic{Level: level, Msg: msg, Attrs: attrs})
}

// TEE mode values. The empty string is treated as TEEModeNone so an
// omitted block is the safe default. nvidia-cc-tdx pairs the GPU CC
// engine with an Intel TDX confidential VM; nvidia-cc-snp pairs it
// with AMD SEV-SNP; dstack-tdx is a CPU-only Intel TDX CVM managed by
// dstack (Phala Cloud and self-hosted dstack alike). stub is a
// developer-only mode that produces a well-formed-but-untrusted
// evidence bundle so the whole pipeline (config gate, attestation
// endpoint, proxy verifier, capability badge) can be exercised without
// real H100 hardware. The proxy rejects stub evidence unless
// explicitly opted in.
//
// These MUST equal the inject.TEEMode* wire constants — the values
// travel to the proxy verbatim, and a drift here advertises a mode no
// verifier recognises. Pinned by TestTEEModesMatchWireConstants rather
// than by aliasing, so all five are covered by one check.
const (
	TEEModeNone           = "none"
	TEEModeStub           = "stub"
	TEEModeNvidiaCCTDX    = "nvidia-cc-tdx"
	TEEModeNvidiaCCSEVSNP = "nvidia-cc-snp"
	TEEModeDstackTDX      = "dstack-tdx"
)

// TEE dataflow values — where plaintext comes to rest relative to the
// attested boundary. See TEEConfig.Dataflow.
const (
	TEEDataflowSealedLocal         = "sealed_local"
	TEEDataflowAttestedPassthrough = "attested_passthrough"
)

// TEE upstream-attestation protocols. See TEEUpstreamAttestationConfig.
const (
	// TEEUpstreamProtocolACI1 is Attested Confidential Inference v1, as
	// defined by Dstack-TEE/private-ai-gateway and served today by
	// Phala under inference.phala.com / api.redpill.ai / tee.redpill.ai
	// (one deployment, three hostnames — verified 2026-09-24).
	TEEUpstreamProtocolACI1 = "aci/1"

	// TEEUpstreamProtocolTinfoilV3 is a Tinfoil router appraised through
	// its V3 attestation document (upstreamattest.AppraiseTinfoil). V2 binds
	// no nonce and is not accepted.
	TEEUpstreamProtocolTinfoilV3 = "tinfoil/v3"

	// TEEUpstreamProtocolTinfoilGatewayV1 is Tinfoil's inference gateway,
	// with the node appraising each model enclave behind it
	// (upstreamattest.TinfoilGatewayGate) and sealing every prompt to the
	// key that enclave attests, so the gateway relays ciphertext. base_url
	// is the gateway's API root, and the declared model ids are its
	// catalog's names.
	TEEUpstreamProtocolTinfoilGatewayV1 = "tinfoil-gateway/v1"
)

// defaultUpstreamAttestationRefresh bounds how long a verified upstream
// verdict is reused.
//
// Shorter than the node's own 1h attestation refresh, and deliberately so:
// our own evidence describes a machine we control, while this describes one
// whose routing table is mutable at runtime behind an admin token. The
// upstream's keyset `not_after` (~26 days when measured) is far too coarse to
// be the only bound.
const defaultUpstreamAttestationRefresh = 15 * time.Minute

// TEEConfig is the opt-in confidential-computing block. When Mode is
// none (or unset) the node behaves as today and operators trust their
// host. When Mode is any other value, the node advertises itself as
// TEE-capable on /v1/zs/details, exposes /v1/zs/attestation, and
// the relying-party proxy must verify the attestation evidence before
// routing prompts here. See docs/tee.md for the operator-facing setup and
// the protocol module's TEE.md for the wire surface.
//
// The hard rule is Dataflow's, not Mode's — read that field's godoc.
type TEEConfig struct {
	Mode string `yaml:"mode"`

	// Dataflow declares where plaintext terminates relative to the
	// attested boundary, and is the gate `llm.provider` used to be
	// checked against directly.
	//
	//   sealed_local          the node runs the weights itself, inside
	//                         the CVM. Requires llm.provider=local.
	//   attested_passthrough  the node decrypts inside the CVM and
	//                         forwards to exactly one named upstream
	//                         under enforced zero-retention.
	//
	// THE DEFAULT IS sealed_local, AND THAT DEFAULTING IS WHY THE KEY
	// EXISTS. The check it replaces could simply have been relaxed to
	// admit passthrough providers; then an operator who set tee.mode
	// while pointed at a hosted API would silently get the weaker
	// claim under the same badge. Making the weaker posture something
	// you have to TYPE means forgetting produces a startup failure
	// instead.
	//
	// The right question was never "which provider" — it is where
	// plaintext comes to rest relative to the measurement, which is
	// also exactly what the payer is told (inject.TEEPosture). An
	// allowlist of provider names answers a different question and
	// drifts from the claim.
	Dataflow string `yaml:"dataflow"`

	Attestation TEEAttestationConfig `yaml:"attestation"`

	// UpstreamAttestation turns `attested_passthrough` from "one named
	// upstream we trust" into "one named upstream we CHECK". Empty
	// leaves the dataflow exactly as it was.
	UpstreamAttestation TEEUpstreamAttestationConfig `yaml:"upstream_attestation"`
}

// TEEUpstreamAttestationConfig describes an upstream whose own enclave this
// node verifies before it will forward a prompt there.
//
// It exists because `attested_passthrough`'s legal upstream set was xAI alone,
// on the strength of a response header plus a contract, and the gate's own rule
// for widening is to build an enforcement mechanism rather than extend a name
// list. An upstream that publishes a nonce-bound hardware quote, binds its
// serving TLS key inside that quote, and signs a per-request receipt naming
// which enclave served the prompt is that mechanism.
//
// NOTE WHAT IT IS NOT. Verifying an upstream's enclave says nothing about the
// weights it loaded — Phala's own session documents report
// `model_weights_provenance: unknown`, and `serving_software_known_good:
// unknown` besides, which is narrower than it sounds: the model CVM's compose
// pins every image by digest, so the engine cannot change without moving
// compose_hash; what nobody attests is that the pinned digest is a build
// anyone vetted. A CC-GPU attestation likewise proves a genuine confidential
// GPU exists, not that it is the one bound to the CPU TEE that answered. Those
// gaps are theirs to close, and until they do this tier sits BELOW sealed local
// rather than beside it.
//
// IT SCOPES THE LLM ROUTE, AND NOTHING ELSE — say so rather than leave it to
// be inferred, because the block sits under tee.* among keys that describe the
// whole node. Two consequences that look like oversights and are not:
//
//   - It is legal with tee.mode unset. The claim is about where this node
//     forwards, which a node outside any enclave can constrain and enforce just
//     as well. validateTEE therefore checks this block ahead of its mode switch;
//     main.go's boot gate reads Enabled() with no mode condition, and the two
//     have to agree or a misconfigured block reaches a fatal network-facing
//     appraisal with nothing validated.
//   - It adds no egress gate of its own. image_llm is reached only through the
//     tee.dataflow switch (validateTEEEgressImage) and the built-in tools are
//     deliberately never gated (see Config.EgressBuiltinTools). Neither is a
//     hole here. The tier that names this block, upstream_attested, is derived
//     only under tee.mode with attested_passthrough (Config.textRetention), so
//     a node with this block and no tee.mode publishes exactly the posture it
//     published before, with no claim an unverified image route could
//     contradict. Under tee.mode the dataflow switch holds the image route to
//     the same bar, and CombineRetention folds its tier into any chat model
//     that reaches it.
type TEEUpstreamAttestationConfig struct {
	// Protocol selects the verifier class. "" disables the whole block;
	// "aci/1", "tinfoil/v3" and "tinfoil-gateway/v1" are implemented.
	//
	// Named for the protocol rather than the vendor deliberately. Phala
	// runs one deployment of ACI/1 under three hostnames, and the
	// verifier arithmetic is the same for anyone else who speaks it —
	// so a second provider is config, not a rewrite.
	Protocol string `yaml:"protocol"`

	// RequireUpstreamProviders restricts which of the gateway's own
	// upstreams may serve this node's declared models, matched against
	// the `providers` array on its /v1/models entries.
	//
	// THIS IS THE FIELD THAT DECIDES WHO READS THE PROMPT, and leaving
	// it empty is a real choice rather than a default. Measured
	// 2026-09-24 on inference.phala.com: of 269 live sessions, 126 went
	// to Chutes, ~125 to Phala's own GPU CVMs, 16 to NEAR AI and 1 to
	// Tinfoil — and the NEAR AI sessions carried
	// `tcb_up_to_date: refuted`. An unrestricted node advertising this
	// tier names an enclave it verified and forwards to whichever vendor
	// the catalog happens to route that model to.
	//
	// Empty therefore means UNRESTRICTED and validateTEE refuses it
	// under this dataflow; it is spelled as a list rather than inferred
	// so the restriction is legible in the measured config.
	RequireUpstreamProviders []string `yaml:"require_upstream_providers"`

	// RequireModelRepos is require_upstream_providers' tinfoil/v3 twin:
	// the enclave identities the router may route this node's declared
	// models to, matched against the router's published map
	// (upstreamattest.CheckTinfoilModels). An identity is the entry's
	// config-registry project ("tinfoil-inference/<name>") where it names
	// one, else its GitHub repository ("owner/name"); the field keeps its
	// name because deployed configs carry it. Tinfoil's model entries name
	// only a project since 2026-12, so a config listing their old
	// tinfoilsh/confidential-* repositories matches nothing.
	//
	// The same reasoning makes it required. Appraising the router says
	// which code reads the prompt first; the router then forwards to a
	// model enclave chosen by its own config, and this list is what holds
	// that choice to one the operator named in the measured config.
	// Refused under aci/1, and require_upstream_providers under
	// tinfoil/v3, because a field the protocol ignores would read as a
	// constraint to anyone checking this node's measured config.
	RequireModelRepos []string `yaml:"require_model_repos"`

	// AllowRootBackdoorEnv exempts named dstack root-shell env channels
	// in the UPSTREAM's measured compose — attest.RootBackdoorEnvs()
	// entries only; any other name is a startup error
	// (validateUpstreamAttestation).
	//
	// THIS IS A CONCESSION, NOT A SETTING, and the upstream we route to
	// needs none: Phala's gateway declares no root-shell env (measured
	// 2026-10-21), so leaving this empty is what refuses one that starts
	// to. Our own compose policy refuses the same names on our own nodes.
	// dstack measures env NAMES and not VALUES, so the channel is visible and
	// its use is not; RTMR3 records BOOT and not runtime, so a shell
	// changes what runs while every other check keeps passing. Naming
	// one here caps what a clean upstream appraisal means.
	//
	// It is config rather than a constant precisely so it rides the
	// measured compose: a payer reading this node's own app_compose sees
	// which exception its operator took. A name listed here that an
	// appraisal actually used is also published on the evidence bundle —
	// see inject.UpstreamAttestation.
	AllowRootBackdoorEnv []string `yaml:"allow_root_backdoor_env"`

	// RefreshInterval bounds how often the upstream's attestation is
	// re-verified. Zero means defaultUpstreamAttestationRefresh.
	//
	// The upstream's keyset carries its own `not_after` and the lease
	// never outlives it regardless of what is set here. Expiry and
	// REDEPLOY are different events: expiry re-verifies, but a changed
	// compose_hash, app_id or os_image_hash must re-APPRAISE, or a
	// redeploy onto an unrecognized image inherits the old verdict.
	RefreshInterval time.Duration `yaml:"refresh_interval"`
}

// Enabled reports whether this node verifies its upstream's enclave.
func (c TEEUpstreamAttestationConfig) Enabled() bool { return c.Protocol != "" }

// ResolvedRefreshInterval is RefreshInterval with the default applied. Read
// this rather than the field: zero means the default, not "never re-verify".
func (c TEEUpstreamAttestationConfig) ResolvedRefreshInterval() time.Duration {
	if c.RefreshInterval <= 0 {
		return defaultUpstreamAttestationRefresh
	}
	return c.RefreshInterval
}

// ComposePolicy is the content policy this node applies to the UPSTREAM's
// measured compose — not to its own. See attest.ACIUpstreamComposePolicy.
//
// One resolver, so the policy the boot gate enforces and the exemption list
// the node publishes to payers are derived from the same field. Two readers of
// AllowRootBackdoorEnv would let the node verify under one concession and
// advertise another, which is the failure this whole block exists to prevent.
func (c TEEUpstreamAttestationConfig) ComposePolicy() attest.ComposePolicy {
	return attest.ACIUpstreamComposePolicy(c.AllowRootBackdoorEnv)
}

// ResolvedDataflow is Dataflow with the default applied. Read it
// rather than the raw field: an empty value means sealed_local, and a
// caller comparing the raw string against TEEDataflowSealedLocal would
// get "no" for the default case.
func (c TEEConfig) ResolvedDataflow() string {
	if c.Dataflow == "" {
		return TEEDataflowSealedLocal
	}
	return c.Dataflow
}

// IsAttestedPassthrough reports whether this node forwards plaintext
// out of the CVM to a named upstream. False when TEE is off entirely —
// a non-TEE node has no attested boundary for plaintext to cross, so
// the question does not apply and the answer must not be "yes" merely
// because someone left the key set.
func (c TEEConfig) IsAttestedPassthrough() bool {
	return c.Enabled() && c.ResolvedDataflow() == TEEDataflowAttestedPassthrough
}

// TEEAttestationConfig governs how the node mints attestation evidence
// the proxy can verify. NRASURL is the NVIDIA Remote Attestation
// Service endpoint; the v1 verifier on the proxy posts the GPU EAT JWT
// here and trusts the signed verdict. RefreshInterval bounds how often
// the node mints fresh evidence (the report includes a freshness
// timestamp; stale > 2x this interval is served as 503 from
// /v1/zs/attestation). EvidenceCachePath persists the most recent
// bundle across restarts so a brief node bounce doesn't drop the
// operator out of the proxy's verified set.
type TEEAttestationConfig struct {
	NRASURL           string        `yaml:"nras_url"`
	RefreshInterval   time.Duration `yaml:"refresh_interval"`
	EvidenceCachePath string        `yaml:"evidence_cache_path"`

	// PCCSURL is the Provisioning Certification Service this node reads
	// Intel's revocation and TCB collateral from, to carry alongside its
	// quote. Empty means Phala's CORS-enabled mirror.
	//
	// The default matters more than it looks: a BROWSER payer cannot
	// reach Intel's own PCS at all (it serves no CORS headers), so a
	// node pointed somewhere exotic ships documents its clients could
	// not have obtained independently — and the only symptom is a
	// verification that fails. Change it for a PCCS inside your own
	// network, not to "use the authoritative source".
	//
	// A wrong value costs the bundle its collateral and nothing else:
	// the fetch is never fatal, and a verifier with no carried
	// collateral fetches its own, which is what every verifier did
	// before this field existed.
	PCCSURL string `yaml:"pccs_url"`
}

// Enabled reports whether this node has opted into TEE mode. The
// canonical reader for the tri-state (unset / "none" / specific mode):
// only an explicit non-none value flips the gates that demand local
// inference and a working attestation surface.
func (c TEEConfig) Enabled() bool {
	return c.Mode != "" && c.Mode != TEEModeNone
}

type ServerConfig struct {
	// Listen carries the public protocol routes (/v1/*). PrivateListen,
	// when non-empty, peels /healthz, /livez and /metrics off onto a
	// separate listener so an operator can keep ops endpoints off the
	// public interface and out of any per-IP rate-limit accounting. Empty
	// PrivateListen colocates everything on Listen (back-compat).
	Listen        string        `yaml:"listen"`
	PrivateListen string        `yaml:"private_listen"`
	ReadTimeout   time.Duration `yaml:"read_timeout"`
	WriteTimeout  time.Duration `yaml:"write_timeout"`
	IdleTimeout   time.Duration `yaml:"idle_timeout"`
	// SSEKeepAliveInterval is how often a byte-silent streaming response emits
	// a plaintext ": zs-keepalive" SSE comment frame during the gap before the
	// first token (or any long inter-token gap), so an L7 reverse proxy / load
	// balancer fronting this node or a relay does not reset the idle HTTP/2
	// stream at its own idle timeout. Keep it comfortably below the smallest
	// idle timeout in front of the node (nginx proxy_read_timeout 60s,
	// Cloudflare ~100s, ALB 60s are common). 0 disables it; a negative value is
	// clamped to 0 with a startup WARN (see validate).
	SSEKeepAliveInterval time.Duration `yaml:"sse_keepalive_interval"`

	// Graceful-drain budget on SIGTERM. The three stages run in order and are
	// additive, so an orchestrator's own kill deadline (k8s
	// terminationGracePeriodSeconds, systemd TimeoutStopSec) must exceed
	// DrainGrace + DrainTimeout + ShutdownTimeout or it SIGKILLs mid-drain and
	// undoes the whole point.
	//
	// DrainGrace keeps honoring tickets ISSUED BEFORE the drain, so requests
	// already on the wire land instead of racing the flag. New reservations are
	// refused from the instant SIGTERM arrives regardless. 0 refuses
	// already-issued tickets immediately.
	DrainGrace time.Duration `yaml:"drain_grace"`
	// DrainTimeout bounds how long shutdown waits for ADMITTED inference to
	// finish. Sized for the worst-case single response this node serves (a long
	// stream, a video render), not for an average — the whole point is to never
	// truncate work a payer already paid for. 0 skips the wait, restoring the old
	// kill-in-flight-work behavior.
	DrainTimeout time.Duration `yaml:"drain_timeout"`
	// ShutdownTimeout bounds the final srv.Shutdown once inference has drained —
	// it covers idle keep-alives and any connection that outlived its request,
	// not inference itself.
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`

	TLS TLSConfig `yaml:"tls"`
}

// TLSMode values.
const (
	TLSModeOff                  = "off"
	TLSModeManual               = "manual"
	TLSModeACME                 = "acme"
	defaultACMECacheDir         = "./tls-cache"
	defaultACMEPropagationDelay = 30 * time.Second
	defaultACMEPropagationTTL   = 6 * time.Minute
	defaultIPSyncInterval       = time.Minute
	// defaultIPSyncTTL matches defaultIPSyncInterval on purpose: the whole
	// point of the loop is a node whose public IP moves, so the published
	// record must not outlive the detection cadence — a resolver that
	// cached the old address for longer than it takes us to notice the
	// drift keeps sending clients to an address we already replaced.
	defaultIPSyncTTL  = time.Minute
	minIPSyncInterval = time.Minute
	// llm.health_check defaults. minLLMHealthCheckInterval floors the
	// interval so a typo'd value can't hammer the upstream's /v1/models
	// on a tight loop; the default interval is comfortably above it.
	defaultLLMHealthCheckInterval         = 30 * time.Second
	defaultLLMHealthCheckTimeout          = 5 * time.Second
	defaultLLMHealthCheckFailureThreshold = 2
	minLLMHealthCheckInterval             = 5 * time.Second
	// llm.openai retry defaults — conservative on purpose: a couple of
	// quick attempts to ride out a transient overload without making the
	// user wait long. maxLLMRetries / maxLLMRetryTotalCap are ceilings the
	// validator enforces so an operator can't turn the knob into an
	// unbounded stall.
	defaultLLMMaxRetries     = 2
	defaultLLMRetryBaseDelay = 250 * time.Millisecond
	defaultLLMRetryMaxDelay  = 2 * time.Second
	defaultLLMRetryTotalCap  = 5 * time.Second
	maxLLMRetries            = 5
	maxLLMRetryTotalCap      = 30 * time.Second
	// LetsEncryptProductionCA is the ACME directory the node points at when
	// the operator hasn't set one explicitly. The staging endpoint
	// (https://acme-staging-v02.api.letsencrypt.org/directory) is the right
	// choice for testing the wiring without burning rate-limit quota.
	LetsEncryptProductionCA = "https://acme-v02.api.letsencrypt.org/directory"
)

// TLSConfig opts the public listener into HTTPS. Mode "off" (or unset)
// keeps the existing plaintext behaviour. Mode "manual" loads a cert +
// key pair from disk once at startup. Mode "acme" provisions and
// renews a Let's Encrypt cert in the background using a DNS-01
// challenge against the operator's NFD (the only DNS provider this
// node supports). The private listener is never wrapped in TLS.
type TLSConfig struct {
	Mode   string       `yaml:"mode"`
	Manual ManualTLS    `yaml:"manual"`
	ACME   ACMEConfig   `yaml:"acme"`
	IPSync IPSyncConfig `yaml:"ip_sync"`
}

// ManualTLS points at an on-disk cert + key pair. No on-disk-watch
// reload in v1; operators rotate by restarting the node after their
// renewal tooling (certbot, etc.) updates the files.
type ManualTLS struct {
	CertPath string `yaml:"cert_path"`
	KeyPath  string `yaml:"key_path"`
}

// ACMEConfig governs automatic provisioning. Domains is the SAN list;
// the first entry is the primary. When omitted, the node derives the
// apex FQDN from the operator's NFD on chain at startup (see
// resolveACMEDomainsFromNFD in main.go). Email is the ACME account
// contact. CacheDir holds account state, issued certs, and renewal
// metadata — must be writable and survive restarts (otherwise the
// node will rate-limit itself by re-registering on every boot).
// DirectoryURL defaults to LetsEncryptProductionCA. DNS-01 always
// runs against the operator's NFD u.dns; there is no other supported
// provider, so no provider knob exists.
// PropagationDelay forces the solver to wait this long after writing the
// TXT record before it begins polling for visibility. Necessary because
// the NFD record-publish path is asynchronous (chain confirmation →
// NFD indexer rescan → authoritative DNS zone refresh — querying any
// sooner causes recursive resolvers to cache the NXDOMAIN response per
// the SOA MINIMUM TTL, poisoning the rest of the propagation window).
// PropagationTimeout caps how long the solver waits for the TXT record
// to be visible before giving up on a challenge. Should comfortably
// exceed PropagationDelay plus observed worst-case propagation.
type ACMEConfig struct {
	Domains            []string      `yaml:"domains"`
	Email              string        `yaml:"email"`
	CacheDir           string        `yaml:"cache_dir"`
	DirectoryURL       string        `yaml:"directory_url"`
	PropagationDelay   time.Duration `yaml:"propagation_delay"`
	PropagationTimeout time.Duration `yaml:"propagation_timeout"`
}

// Enabled reports whether the public listener should be wrapped in TLS.
func (t TLSConfig) Enabled() bool {
	return t.Mode != "" && t.Mode != TLSModeOff
}

// IPSyncConfig opts the node into a periodic background loop that
// detects the node's public IP address(es) and rewrites the apex A
// and/or AAAA record on the operator's NFD whenever they change.
// Detection uses https://api64.ipify.org over an IPv4-pinned and/or
// IPv6-pinned dialer, matching `nfd-dns set-apex auto --ip-version`.
// The loop only runs when TLS is on (mode != "off") and the operator's
// NFD app id is known — clients only reach the node by NFD-derived
// FQDN when TLS is terminating in-process, so syncing the record
// otherwise is pointless chain churn.
//
// IPv4 / IPv6 are *bool tri-state knobs:
//
//   - omitted (nil) — auto-detect: probe this family every tick and
//     publish the apex record if the host has a public address on it.
//     A family with no public address is the normal case and is logged
//     at debug, not warn. This is the default for both families, so
//     `ip_sync: {enabled: true}` "just publishes whatever I have".
//   - true — require: the operator asserts the host has a public address
//     on this family; a sustained detect failure is logged at warn.
//   - false — disable: never probe or publish records for this family.
//
// Setting ip_sync.enabled with *both* families explicitly false is a
// config error (see validateTLS) — the loop would tick forever doing
// nothing.
//
// Each tick that detects a changed IP for any active family submits an
// on-chain `u.dns` update signed by the NFD owner, with both A and AAAA
// changes folded into a single transaction; so the loop is opt-in
// (Enabled defaults to false) and idempotent at the value level (cached
// last-IP per family short-circuits a no-op tick).
type IPSyncConfig struct {
	Enabled  bool          `yaml:"enabled"`
	IPv4     *bool         `yaml:"ipv4"`
	IPv6     *bool         `yaml:"ipv6"`
	Interval time.Duration `yaml:"interval"`
	TTL      time.Duration `yaml:"ttl"`
	URL      URLSyncConfig `yaml:"url"`
}

// URLSyncConfig toggles the ip_sync URL reconcile path that keeps the
// on-chain NodeRecord.baseUrl in step with the node's canonical
// NFD-derived endpoint ("https://<nfd-public-suffix>:<port>"). The
// Enabled *bool is tri-state on purpose, mirroring ipv4/ipv6: nil
// (omitted) defaults to true so `ip_sync: {enabled: true}` ships URL
// sync as well; explicit false is the only way to disable it. Setting
// url.enabled: false is the documented escape hatch for operators
// fronting the node with a CDN / external reverse proxy where the
// canonical port-from-listen-address doesn't match the public endpoint.
type URLSyncConfig struct {
	Enabled *bool `yaml:"enabled"`
}

// IPv4Enabled reports whether the loop should probe/publish A records —
// true for the omitted (auto-detect) and explicit-true (require) cases,
// false only when the operator explicitly set ipv4: false. The nil →
// true mapping is materialized here rather than at struct init so the
// YAML tri-state survives load. main.go reads the *bool directly to
// distinguish auto from required.
func (c IPSyncConfig) IPv4Enabled() bool {
	return c.IPv4 == nil || *c.IPv4
}

// IPv6Enabled mirrors IPv4Enabled for AAAA records: true unless the
// operator explicitly set ipv6: false. (Pre-dual-stack the default was
// off; it is now auto-detect — a v4-only host simply finds no public v6
// address and skips the AAAA record without complaint.)
func (c IPSyncConfig) IPv6Enabled() bool {
	return c.IPv6 == nil || *c.IPv6
}

// URLEnabled reports whether the loop should reconcile
// NodeRecord.baseUrl on every tick. Defaults to true (the nil case);
// disabled only on explicit url.enabled: false.
func (c IPSyncConfig) URLEnabled() bool {
	return c.URL.Enabled == nil || *c.URL.Enabled
}

type LoggingConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// HayaiConfig governs envelope handling on the node side. The node holds NO
// long-lived age identity: inbound envelopes are sealed to a short-lived,
// in-memory ephemeral recipient that rotates and is never persisted (mandatory
// forward secrecy — see internal/server/ephemeral.go). There is no node.key.
// Prompt-carrying endpoints (/v1/chat/completions, /v1/responses) accept
// only Content-Type: application/vnd.zs+json envelopes admitted via a
// reserve-issued ticket; non-envelope POSTs are rejected unconditionally.
//
// The reservation fields (§3a) govern the /v1/zs/reserve admission layer.
// Two Algorand accounts are distinguished:
//
//   - OwnerAddr is the operator's *owner* address — the address the
//     escrow's settle inner-pay disburses to. Its private key is NOT
//     loaded on the node; operators keep it cold (hardware wallet,
//     rekeyed, offline) so a node compromise doesn't expose the funds.
//   - SigningAddr is a separate signing address whose private key lives
//     in the proto/keystore (loaded from a *_MNEMONIC env var or a cloud
//     secret URL — see proto/keystore for the providers) and signs
//     tickets. Compromise of this key lets an attacker forge tickets but
//     not move funds; the signing address can be rotated independently.
//     validate() enforces that the configured SigningAddr is present in
//     the assembled keystore.
//
// The other fields:
//   - MaxActiveTickets caps concurrent admitted work per model: a
//     ticket occupies a slot from reserve until consume+complete (or
//     expiry). Reserve returns 429 at the cap. Acts as the default
//     per-model cap; any entry in Models may override it via its own
//     max_active_tickets. Per-model pools are independent — there is
//     no shared cross-model ceiling.
//   - TicketTTL is the ticket expiry window (5s default; kept tight so
//     an abandoned reserve frees its slot quickly).
//   - Models maps model id → operator-declared per-model config
//     (pricing, sizing/modalities ceiling, capacity). Presence in the
//     map is the operator's "I serve this" signal — independent of
//     whether the upstream's /v1/models lists the id.
//     ModelConfig.Pricing carries (input_rate, output_rate) in USD per
//     1,000,000 tokens (e.g. 0.15 = $0.15 / 1M tokens, the unit most AI
//     providers quote), converted to microUSDC/1M at reserve time (USDC
//     has 6 decimals and is dollar-pegged, so the conversion is a
//     straight ceil(usd_per_1m * 1_000_000)). A free model is stated
//     explicitly: {input_rate: 0, output_rate: 0}. An empty pricing
//     entry ({}) — or omitting the pricing field entirely — is a "use
//     the default" placeholder, valid only when DefaultPricing is set
//     (see ResolveModelPricing).
//   - DefaultPricing is the operator's catch-all rate applied to any
//     model the LLM provider discovers that doesn't have an explicit
//     entry in Models (and to {} / omitted-pricing entries). Lets
//     operators avoid retyping rates for every model their backend
//     exposes; per-model overrides still win when present. A default of
//     {input_rate: 0, output_rate: 0} makes every model the node serves
//     free. Optional, but at least one of DefaultPricing or a non-empty
//     Models map must be set, and the node refuses to start otherwise.
//   - Oracle configures the ALGO/USD price feed used at reserve time.
type HayaiConfig struct {
	// OperatorID is the stable on-chain id assigned to the operator that
	// owns this node by ZeroSignalEscrow.createOperator. The node stamps this onto
	// every minted ticket so the contract's open() call can resolve the
	// operator box. Required; id 0 is reserved as the "unset" sentinel.
	OperatorID uint64 `yaml:"operator_id"`
	// NodeID is the stable per-operator id of THIS node, assigned by
	// ZeroSignalEscrow.createNode (within OperatorID). The node stamps it onto
	// every minted ticket and advertises it on /v1/zs/details; the
	// contract's open() resolves the node box (and the node's signing key)
	// from (operator_id, node_id). Required; id 0 is the "unset" sentinel.
	// SigningAddr / Identity below are this node's, verified against the
	// on-chain NodeRecord at startup.
	NodeID uint64 `yaml:"node_id"`
	// NFDAppID is the optional NFD app id this operator publishes its
	// human-readable name under. Stored on-chain in the operator box;
	// the node carries the value here only so it can be supplied to
	// updateOperator from a TUI or migration script.
	NFDAppID uint64 `yaml:"nfd_app_id"`
	// NFDRecordName is an optional DNS label published as a named A/AAAA
	// resource record inside the NFDAppID NFD's u.dns, instead of the
	// apex ("@"). Empty (the default) keeps apex behavior: the node
	// publishes itself at the NFD's public suffix, and an operator who
	// wants node1.base.algo.xyz must own a segment NFD node1.base.algo
	// pointed at by NFDAppID. A bare label like "node1" publishes A/AAAA
	// under name "node1" in base.algo's u.dns, so node1.base.algo.xyz
	// resolves with no segment NFD, and the operator URL + ACME cert
	// domain become node1.<public-suffix>. Node-local: it feeds
	// BuildOperatorURL (whose result ip_sync writes onto
	// NodeRecord.baseUrl) — it is never read back from chain.
	// Validated as a DNS label by nfd.ValidateRecordLabel.
	NFDRecordName    string `yaml:"nfd_record_name"`
	OwnerAddr        string `yaml:"owner_addr"`
	SigningAddr      string `yaml:"signing_addr"`
	MaxActiveTickets int    `yaml:"max_active_tickets"`
	// PayerSlotCap bounds how many of a model's active-ticket slots a single
	// authenticated payer may hold at once — without it, one opted-in payer at
	// the per-account rate limit can hold a model's whole pool. Default 4
	// (seeded in defaults()); per-model override via zs.models[].payer_slot_cap.
	// 0 disables the per-payer cap. A concurrency cap complementing the
	// reserve_per_account rate limit; only sybil-robust once the payer signature
	// is enforced (require_payer_sig, default on). Documented for operators under
	// "Capacity & memory" in docs/operator-guide.md.
	PayerSlotCap int           `yaml:"payer_slot_cap"`
	TicketTTL    time.Duration `yaml:"ticket_ttl"`
	// DefaultExpiresAfter is the fallback ticket lifetime (the signed
	// Ticket.ExpiresAt) for any model that doesn't declare its own
	// expires_after. It is the *settlement-complete* deadline the
	// contract reads to gate refund_inactive — deliberately decoupled
	// from TicketTTL (the open-call admission window). Defaults to 5m so
	// slower / more complex / reasoning models settle without per-model
	// hand-tuning. It does NOT delay the happy path: the proxy's
	// co-signed atomic settle still fires seconds after delivery, so a
	// larger value only widens the window before an abandoned ticket
	// becomes refundable to the payer via refund_inactive. Models that
	// can run longer still (image / video) raise it per-model via
	// ModelConfig.ExpiresAfter. Must be >= TicketTTL. See ExpiresAfterFor.
	DefaultExpiresAfter time.Duration `yaml:"default_expires_after"`
	// Models is the operator-declared per-model catalog. Keyed by model
	// id; each entry bundles pricing, the defense-in-depth sizing /
	// modalities ceiling, and the per-model concurrency cap. Presence
	// is the operator's authoritative "I serve this" signal — used by
	// reserve, /v1/models, and /v1/zs/details independent of what
	// the upstream's discovery lists. Replaces the older parallel
	// zs.model_pricing and zs.model_context_windows maps in one
	// shape. See ModelConfig for field semantics.
	Models map[string]ModelConfig `yaml:"models"`
	// DefaultPricing is the catch-all rate applied to any discovered
	// model that doesn't appear in Models (and to entries whose
	// `pricing` field is omitted or `{}`). May itself be {input_rate: 0,
	// output_rate: 0} — a free node. nil = no default (only models
	// declared under Models with explicit non-placeholder pricing are
	// servable; back-compat with pre-default configs). validate()
	// rejects a default of {} (no rate set).
	DefaultPricing *ModelPricing `yaml:"default_pricing,omitempty"`
	// ToolPricing is the provider-wide default per-call tool-pricing surface
	// (SPEC.md "Per-call tool pricing"): it prices both vendor server-side tools
	// (web_search, x_search, ...) and node zs_ built-ins the operator opts into
	// charging for. Per-model overrides live at Models[id].ToolPricing. nil ⇒
	// vendor server-side tools are stripped by default (default-deny) and zs_
	// tools are free. See ToolPricingConfig and Config.ResolveToolPricing.
	ToolPricing *ToolPricingConfig `yaml:"tool_pricing,omitempty"`
	// Coordinates configures the model-taxonomy discovery sources (advisory).
	// Per-model declared coordinates live on ModelConfig.Coordinates; this
	// block holds the node-wide discovery toggles — currently just the opt-in
	// HuggingFace Hub lookup on the ?expand=coordinates deep path.
	Coordinates CoordinatesDiscoveryConfig `yaml:"coordinates,omitempty"`

	// Provenance holds the (non-operator-configurable) model-identity gate
	// state. Every advertised model must carry a checkable identity (a source
	// pointer or a frontier-whitelist match). See ProvenanceConfig.
	Provenance ProvenanceConfig `yaml:"provenance,omitempty"`

	Oracle OracleConfig `yaml:"oracle"`

	// SigningBalance configures the background poller that exposes the hot
	// signing address's ALGO balance on /metrics. See SigningBalanceConfig.
	SigningBalance SigningBalanceConfig `yaml:"signing_balance"`

	// MinCharge configures the per-request minimum charge — the floor
	// pinned on every paid-model ticket as min_price and clamped up to
	// at settlement (on non-zero usage; a failed inference still
	// refunds in full). See SPEC.md §3a "Minimum charge" and
	// MinChargeConfig.
	MinCharge MinChargeConfig `yaml:"min_charge"`

	// Reserve tunes realistic reserve sizing (the cap the node applies to a
	// caller's declared input_count, plus the advertised tool-loop
	// headroom) and the inference-time input-budget enforcement that makes
	// shrinking the reserve safe. See ReserveConfig and SPEC.md §3a.
	Reserve ReserveConfig `yaml:"reserve"`

	// InjectSafetyIdentifier controls whether the node fills OpenAI's
	// `safety_identifier` request field with `zs:` + base64(HMAC-SHA256 of the
	// verified-on-chain payer address under an operator-scoped secret key),
	// when the caller hasn't supplied one of their own (a client-supplied value
	// is always preserved). Defaults to false — injection is off unless the
	// operator opts in. Enable it (or NODE_ZS_INJECT_SAFETY_IDENTIFIER=true) to
	// give upstreams that use safety_identifier for abuse / rate-limiting a
	// stable per-payer grain — keyed so a shared upstream can't join one payer
	// across operators. See SPEC.md "OpenAI compatible safety_identifier" and
	// inject.SafetyIdentifierFor.
	InjectSafetyIdentifier bool `yaml:"inject_safety_identifier"`

	// RelayOnly runs the node as a transport-privacy relay with no
	// inference backend of its own: both llm.provider and
	// image_llm.provider MUST be empty and no zs.models may be
	// declared. The node still loads its operator record from chain and
	// proves possession of the operator's signing key (so it cannot
	// impersonate another operator), registers the /v1/zs/relay
	// forwarding route, and answers discovery GETs — but every
	// prompt-carrying route 404s and the settlement / oracle / USDC
	// prechecks are skipped (a relay never serves inference, so it never
	// settles). Requires a non-zero escrow_app_id (the relay directory
	// and operator-record load both read the ZeroSignalEscrow contract).
	// Without this flag a config with both providers empty is treated as
	// a misconfiguration and rejected (Load promotes it to
	// openai_passthrough so the operator gets an actionable error).
	RelayOnly bool `yaml:"relay_only"`

	// RequirePayerSig requires a valid reserve-request payer signature
	// (SPEC.md §3a). ON by default (seeded in defaults()): the node refuses a
	// reserve whose payer_sig is missing, forged, wrong-target, or outside the
	// signature window with 401 invalid_payer_sig. A present signature is
	// verified regardless of this field — it only governs whether a *missing*
	// one is rejected. This is an internal escape hatch (test isolation /
	// non-standard unsigned callers), NOT an operator-tuning surface, so it is
	// deliberately undocumented in the operator guide; leave it on.
	RequirePayerSig bool `yaml:"require_payer_sig"`

	// RequirePayerOptIn requires the payer to hold a prepaid-pool opt-in in the
	// escrow app before a ticket slot is reserved (SPEC.md §3a) — the
	// scarce on-chain resource that turns the authenticated payer into sybil
	// resistance. ON by default (seeded in defaults()): a payer with no opt-in
	// is refused 403 payer_not_opted_in (opt-in state is cached, so steady-state
	// payers don't re-hit chain; a cold-miss budget bounds algod reads under a
	// key-rotating flood and fails closed 503). A no-op unless escrow is
	// enabled. Like RequirePayerSig, an internal escape hatch, not a documented
	// operator knob.
	RequirePayerOptIn bool `yaml:"require_payer_optin"`

	// ReserveAbuseBan enables the node-local, payer-keyed penalty box: a
	// payer that persistently grabs reserve slots and never pays for them
	// (reserve-and-abandon) — or repeatedly trips the per-payer slot cap — earns
	// an escalating, time-boxed ban (never permanent, 24h cap). Only proven
	// (signature-verified) payers are ever struck, and abandons are charged via a
	// ratio rule (not raw counts) so a payer that also pays is never banned.
	// Node-local only — never fed on-chain. ON by default (seeded in defaults());
	// an internal escape hatch like require_payer_sig, not a documented knob —
	// set false only if banning ever misfires.
	ReserveAbuseBan bool `yaml:"reserve_abuse_ban"`

	// EscrowAppID is the deployed ZeroSignalEscrow application id. The node
	// refuses groups whose app id doesn't match. Set to 0 (or omit) for
	// ticket-only admission without on-chain verification.
	EscrowAppID uint64 `yaml:"escrow_app_id"`

	// AllowPrivateRelayTargets disables the relay-forwarder SSRF guard. By
	// default (false) the relay client refuses to dial a target operator whose
	// on-chain BaseURL resolves to a private / loopback / link-local / CGNAT /
	// ULA address — otherwise a malicious operator could register such a BaseURL
	// and turn this relay into a prober against its own LAN. Set to true (or
	// NODE_ZS_ALLOW_PRIVATE_RELAY_TARGETS=true) ONLY for localnet / dev, where
	// operators legitimately run on 127.0.0.1 / 10.x; never in production.
	AllowPrivateRelayTargets bool `yaml:"allow_private_relay_targets"`

	// MempoolPollTimeout bounds how long verifyPaymentGroup polls the
	// node's algod pending pool for the proxy's open() app-call to show
	// up, AFTER the inference POST has been admitted. This is pool
	// visibility, not block confirmation — admission only needs the
	// open() in the pool (algod evaluated the contract's TEAL on pool
	// admission). It's a separate budget from ticket_ttl: ticket_ttl
	// bounds reserve→POST (client side); this bounds POST→open()-visible
	// (waiting out gossip propagation when the proxy submits the open()
	// right before POSTing). Default 5s gives ample propagation slack.
	//
	// On the Solana rail the node sends the open itself, and this bounds
	// the one case that waits on the chain at admission: a send that failed
	// without the cluster's verdict, admitted only if the open lands at
	// confirmed within it.
	MempoolPollTimeout time.Duration `yaml:"mempool_poll_timeout"`

	// MempoolPollInterval is how often the mempool watcher polls
	// algod.PendingTransactions between checks. Default 100ms.
	//
	// This is a latency tax paid in front of every request, not just a
	// tuning knob: the first check runs immediately, so whenever the open()
	// hasn't propagated yet the caller eats a full interval of dead time
	// before inference even starts. It sits inside the caller's
	// time-to-first-token, which is what picky clients time out on.
	// Raising it buys nothing except fewer algod calls.
	MempoolPollInterval time.Duration `yaml:"mempool_poll_interval"`

	// SettlementDBPath is where the settlement ledger's SQLite
	// database lives. A durable path (e.g. "./settlement.db") is the
	// recommended default — it lets the operator recover in-flight
	// settlements across process restarts. Special value ":memory:"
	// picks an ephemeral in-process SQLite DB (loses state on
	// restart, but still exercises the real code path). Leave empty
	// to fall back to the non-durable in-memory Store — useful for
	// integration tests and local smoke runs where durability is
	// irrelevant.
	SettlementDBPath string `yaml:"settlement_db_path"`

	// SettlementLapseGraceSeconds is the duration (in seconds) added
	// to a ticket's expires_at to compute the lapse deadline — the
	// earliest time the driver will call settleLapsed to force-finalize
	// an operator claim the proxy has not yet co-signed. Must match or
	// exceed the ZeroSignalEscrow contract's settlementGraceDefault. Default
	// 300 (5 minutes). Set to 0 to use the driver default.
	SettlementLapseGraceSeconds int `yaml:"settlement_lapse_grace_seconds"`

	// SettlementWatchdogSeconds is the wall-clock delay between
	// MarkServed and the driver's first standalone settle attempt.
	// In the consensus-verified design (see SPEC.md "Operator
	// authentication"), the proxy normally
	// broadcasts an atomic settle group seconds after receipt
	// delivery; a too-eager driver fires its standalone settle
	// against an already-finalized ticket box, wasting ~5,000 µALGO
	// per occurrence (the contract rejects with `ticket not found`
	// or — if it raced through first — silently coexists via the
	// settle() idempotency tweak). A configurable delay lets the
	// operator give the proxy time to settle atomically. Default
	// 30 seconds. Set to 0 to fire immediately on Nudge (legacy
	// behavior; correct but suboptimal).
	SettlementWatchdogSeconds int `yaml:"settlement_watchdog_seconds"`

	// SettlementRetention is the maximum age a terminal-state
	// (settled / failed) settlement_entries row is kept before the
	// background janitor purges it. Compared against the row's
	// updated_at — the time of its most recent state transition —
	// so a settle that took 25 days of retries still gets its full
	// retention window from the terminal transition. Default 720h
	// (30 days). Set to a negative duration to disable retention
	// (rows are kept forever; the janitor no-ops). In-flight rows
	// (served, settling, pending_lapse, lapse_settling) are never
	// purged regardless of age — those are still active state-
	// machine work and silently disposing of one would mask a
	// settlement bug.
	SettlementRetention time.Duration `yaml:"settlement_retention"`

	// SettlementRetentionInterval is how often the janitor wakes
	// up to scan for and purge expired rows. Default 1h. Set to a
	// negative duration to disable the janitor (no automatic
	// purges; an operator can still run a manual VACUUM via the
	// sqlite3 CLI).
	SettlementRetentionInterval time.Duration `yaml:"settlement_retention_interval"`

	// BuiltinTools controls the node-side tool loop. Tools are advertised
	// on /v1/zs/details and invoked when a client's request contains
	// a matching {"type":"zs_*"} entry in tools[]. Default: enabled,
	// with all three built-ins on.
	BuiltinTools BuiltinToolsConfig `yaml:"builtin_tools"`

	// RateLimits configures the public-facing per-IP and per-account
	// throttles applied to /v1/zs/reserve, /v1/chat/completions,
	// /v1/responses, and the discovery GETs. The whole block is
	// optional — when absent, no limiting is applied (the
	// MaxActiveTickets cap is the only admission throttle, which is
	// fine for nodes deployed on a private network or behind an
	// upstream limiter). Set the block on a public-facing node so a
	// flood of /reserve calls can't starve the ticket store. Real
	// client IP is read from CF-Connecting-IP / X-Real-IP /
	// X-Forwarded-For (rightmost) with a fallback to RemoteAddr — see
	// internal/server/realip.go.
	RateLimits RateLimitsConfig `yaml:"rate_limits"`

	// NFD configures the operator's internal NFD-management service
	// (resolve, lookup, mint, renew, edit). The service is reachable
	// in-process for internal subsystems (DNS / cert management,
	// startup self-registration) — no HTTP routes are exposed. The
	// service is always constructed; the network is taken from
	// algod.network and the API URL is derived from there unless
	// APIURL is set.
	NFD NFDConfig `yaml:"nfd"`

	// SelfEviction governs the self-eviction watchdog: an always-on (default)
	// safety check that reads this node's own operator record on a timer (the
	// box, or on Solana the Operator account) and, if it's confirmed gone (the
	// node was admin-evicted, admin-unregistered, or voluntarily unregistered),
	// shuts the process down with a non-zero exit. A removed operator can no
	// longer settle, so the node should stop rather than keep serving.
	// Requires operator_id, and on Algorand escrow_app_id, to do anything.
	SelfEviction SelfEvictionConfig `yaml:"self_eviction"`

	// inferredSources records which Models[id].Source values Load GUESSED from
	// the wire id (inferModelSources) rather than reading from YAML. Not a YAML
	// field — populated by Load only, so a raw HayaiConfig{} reports every
	// source as declared, which is correct: nothing guessed one.
	//
	// It exists because the guess and a runner-reported source can disagree, and
	// the guess must lose. See SourceIsInferred.
	inferredSources map[string]bool
}

// SelfEvictionConfig tunes the self-eviction watchdog. Enabled defaults true
// (seeded in defaults() so an explicit `enabled: false` turns it off — the
// yaml.Unmarshal-on-top-of-defaults merge leaves it true when the key is
// omitted). Interval/Threshold fall back to the eviction package defaults when
// non-positive; see validateSelfEviction.
type SelfEvictionConfig struct {
	Enabled   bool          `yaml:"enabled"`
	Interval  time.Duration `yaml:"interval"`
	Threshold int           `yaml:"threshold"`
}

// NFDConfig governs the internal NFD-management service. The signing
// surface for any mutation (mint / renew / edit) is the same keystore
// that backs ticket signing — there is no separate NFD keystore. The
// network selection is shared with algod.network — there is no
// separate zs.nfd.network knob. The service is always constructed;
// the only knob is APIURL, which lets operators point at a non-default
// NFD HTTP endpoint (tests, localnet algod with a public NFD API, etc.).
type NFDConfig struct {
	// APIURL overrides the per-network NFD HTTP API endpoint. Useful
	// for tests and for operators running algod on localnet who still
	// want to talk to a public NFD API. Production deployments
	// normally leave this empty and let the service derive the URL
	// from algod.network.
	APIURL string `yaml:"api_url"`
}

// BuiltinToolsConfig toggles the built-in tool registry and carries
// per-tool knobs. A nil Enabled value defaults to true — the tools
// advertise and execute unless an operator explicitly opts out.
type BuiltinToolsConfig struct {
	// Enabled globally gates the built-in tool subsystem. When false
	// (explicit), the node behaves as if no tools are registered:
	// /v1/zs/details advertises an empty builtin_tools list and the
	// body rewriter never mutates incoming requests. Nil = true.
	Enabled *bool `yaml:"enabled"`

	// MaxIterations is the ABSOLUTE ceiling on chat→tool→chat rounds — a
	// coarse safety backstop so a pathological model making endless
	// *distinct* tool calls can't pin the upstream forever. It is NOT the
	// primary loop guard: MaxStalledIterations (repeat detection, below)
	// catches a model that's genuinely stuck, while this only bounds the
	// rarer distinct-but-useless chain. 20 is the default (see
	// defaults()); clamp is [1, 20]. Advertised on /v1/zs/details as
	// max_tool_iterations. Note: this does NOT size the escrow reserve —
	// max_price is bounded by the model's context window (worst-case input
	// + max_output), which already covers any iteration count; raising this
	// cap costs no extra escrow, only more actual upstream token spend
	// (billed to the payer up to that ceiling, refunded for the unused
	// portion).
	MaxIterations int `yaml:"max_iterations"`

	// MaxStalledIterations bounds how many CONSECUTIVE tool rounds the
	// model may make WITHOUT progress before the loop aborts as "stuck in
	// a loop". Progress = an iteration that issues at least one builtin
	// tool call (identified by tool name + canonicalized arguments) it has
	// not made before this request; such an iteration resets the stall
	// streak, an all-repeat iteration extends it. This is the real loop
	// guard — a genuine search→read→search chain keeps making progress and
	// runs freely up to MaxIterations, while a model spinning on the same
	// call trips after this many repeats. Node-internal (unlike
	// MaxIterations it is not advertised, since it's a safety heuristic,
	// not serving policy). 3 is the default (see defaults()); clamp is
	// [1, 10].
	MaxStalledIterations int `yaml:"max_stalled_iterations"`

	WebSearch   WebSearchToolConfig   `yaml:"web_search"`
	ImageSearch ImageSearchToolConfig `yaml:"image_search"`
	WebRead     WebReadToolConfig     `yaml:"web_read"`
	Favicons    FaviconsConfig        `yaml:"favicons"`
	// Note: zs_get_time has no per-tool config — it's always registered
	// when the built-in tools subsystem is enabled (it just reports the
	// node's clock; there's nothing to tune).
}

// FaviconsConfig tunes the favicon fetcher that decorates tool-round source
// chips (SPEC § 5.3.1 `action.icons`). Not a tool — the model never calls it;
// it decorates what a search round already found, and the bytes reach only
// the caller's UI.
//
// Every field here is a resource budget, not serving policy, which is why
// none of them enter the policy hash. Turning the block off costs the caller
// a generic link glyph in place of each site mark and nothing else.
type FaviconsConfig struct {
	// Enabled gates the fetcher. Nil = true, matching the other built-in
	// blocks. Turn it off on a node whose egress is metered or locked down:
	// this is the one path that makes the node contact hosts it was not
	// otherwise going to fetch (a search result the model never reads).
	Enabled *bool `yaml:"enabled"`

	// Timeout bounds one tool call's whole fetch batch, not one host: the
	// call's completed status frame waits on it, however many sites the
	// search returned.
	//
	// It is NOT a per-turn bound. A turn can run several tool calls per
	// iteration and up to max_iterations of them, and each call that returns
	// fresh hosts pays this again — so a cold node facing slow hosts can add
	// a multiple of it to time-to-first-token. What actually keeps that
	// bounded in practice is the cache: a hit costs nothing, hosts repeat
	// heavily across a turn, and a host already sent on the stream is
	// skipped outright.
	Timeout time.Duration `yaml:"timeout"`

	// MaxBytes caps one icon's decoded size. Oversize is dropped, never
	// truncated. Clamped down to the wire cap at construction — fetching
	// bytes the frame would then discard is pure waste.
	MaxBytes int `yaml:"max_bytes"`

	// CacheMaxBytes budgets the in-memory host→icon cache. This is the
	// knob that matters for memory: the cache is the reason a warm node
	// adds no latency at all.
	CacheMaxBytes int `yaml:"cache_max_bytes"`

	// CacheTTL is how long a resolved icon stays fresh. Misses are cached
	// for a much shorter slice of it so a site that gains a favicon is
	// picked up without re-probing dead hosts every round.
	CacheTTL time.Duration `yaml:"cache_ttl"`

	// AllowPrivateTargets disables the SSRF guard, exactly as
	// web_read.allow_private_targets does and for the same reason: a
	// source URL that resolves inward would otherwise turn a decoration
	// into a probe of the operator's LAN or cloud metadata endpoint.
	// Localnet / dev only, never production.
	AllowPrivateTargets bool `yaml:"allow_private_targets"`
}

// IsEnabled reports the tri-state default (nil = on).
func (c FaviconsConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// WebSearchToolConfig is the zs_web_search instance config. Zero
// values fall back to package defaults at registration time.
type WebSearchToolConfig struct {
	Enabled    *bool         `yaml:"enabled"`
	MaxResults int           `yaml:"max_results"`
	SafeSearch string        `yaml:"safe_search"`
	Timeout    time.Duration `yaml:"timeout"`
}

// ImageSearchToolConfig is the zs_image_search instance config.
type ImageSearchToolConfig struct {
	Enabled    *bool         `yaml:"enabled"`
	MaxResults int           `yaml:"max_results"`
	SafeSearch string        `yaml:"safe_search"`
	Timeout    time.Duration `yaml:"timeout"`
}

// WebReadToolConfig is the zs_web_read instance config.
type WebReadToolConfig struct {
	Enabled *bool `yaml:"enabled"`

	// MaxBytes caps the markdown handed to the model.
	MaxBytes int `yaml:"max_bytes"`

	// MaxDownload caps the raw document the tool reads off the wire. Distinct
	// from MaxBytes, which caps the conversion *result*: a page can be orders
	// of magnitude larger than the markdown it distills to. Oversize is refused
	// rather than truncated — half an HTML document converts to garbage.
	//
	// This bounds the tool's INPUT, not its memory use. Converting a page costs
	// roughly 20-70x the page's own size in peak heap (the multiple depends on
	// page structure, so there is no single number to quote), because the
	// readability pass builds and scores a DOM of the whole document.
	// MaxConcurrent bounds how many of those run at once; together the two set
	// the ceiling. Size this one as "comfortably larger than any real article"
	// — a long, link-dense page is ~2 MB and a typical one is 200-350 KB — and
	// reach for MaxConcurrent when what you need is less memory.
	MaxDownload int `yaml:"max_download"`

	// MaxConcurrent bounds how many pages the node converts at the same time.
	// Peak memory is roughly max_download x (20-70) x max_concurrent, and this
	// is the term to lower on a memory-capped deployment: it costs latency
	// (reads queue) rather than capability, whereas lowering max_download makes
	// large pages permanently unreadable. 0 uses the package default.
	MaxConcurrent int `yaml:"max_concurrent"`

	Timeout time.Duration `yaml:"timeout"`

	// AllowPrivateTargets disables the zs_web_read SSRF guard, permitting
	// fetches of loopback / RFC1918 / link-local / CGNAT addresses. The tool
	// fetches pages from this node's own network, so by default it refuses to
	// dial private space — otherwise a URL that resolves inward turns a read
	// into a probe of the operator's LAN or cloud metadata endpoint. Set to
	// true (or NODE_ZS_BUILTIN_TOOLS_WEB_READ_ALLOW_PRIVATE_TARGETS=true) ONLY
	// for localnet / dev; never in production. The web_read analogue of
	// zs.allow_private_relay_targets.
	AllowPrivateTargets bool `yaml:"allow_private_targets"`
}

// RateLimitsConfig configures the per-IP and per-account token-bucket
// limits applied at the HTTP layer. The block is **default-on**: when
// the operator omits it, defaults() populates secure baseline values
// for every bucket so any public-facing node is throttled out of the
// box. A partial YAML override (e.g. setting only llm_per_ip) inherits
// defaults for the un-set buckets via yaml.Unmarshal-on-top-of-
// defaults. Setting a bucket's RPS or Burst to zero in YAML explicitly
// disables that bucket while leaving the others active.
//
// Private-deployment operators (private network, behind an upstream
// limiter, or single-tenant) who want no limiter at all set:
//
//	hayai:
//	  rate_limits:
//	    enabled: false
//
// Each bucket is a (RPS, Burst) token bucket: a caller that has been
// idle accrues credit up to Burst, then is rate-limited to RPS over
// sustained traffic. Token-bucket math is implemented by
// golang.org/x/time/rate; see internal/ratelimit for details.
type RateLimitsConfig struct {
	// Enabled is the master switch. nil (the default after defaults())
	// is treated as on; explicit `enabled: false` disables the entire
	// block regardless of per-bucket configuration, so the node skips
	// constructing a limiter and the middleware/inline checks are
	// no-ops. Pointer-bool so we can distinguish "unset" from
	// "explicitly false".
	Enabled *bool `yaml:"enabled,omitempty"`

	// IdleEviction is how long a (bucket, key) entry survives without
	// traffic before the janitor reclaims it. A short value bounds
	// memory growth; a long one preserves the bucket state for
	// returning clients. Default 30 minutes (set by defaults()).
	IdleEviction time.Duration `yaml:"idle_eviction"`

	// MaxKeys caps how many (bucket, key) pairs the limiter holds at
	// once across all buckets, defending against IP-rotation attacks
	// that would otherwise grow the map without bound. The oldest
	// entry by lastSeen is evicted when the cap is hit. Default
	// 100_000 (set by defaults()).
	MaxKeys int `yaml:"max_keys"`

	// ReservePerIP throttles /v1/zs/reserve by client IP. This is
	// the most important bucket — reserve allocates oracle work and a
	// ticket-store slot before any payment, so it's the thinnest
	// public surface to defend. Default rps 2, burst 5.
	ReservePerIP RateLimitBucket `yaml:"reserve_per_ip"`

	// ReservePerAccount throttles /v1/zs/reserve by Algorand
	// PayerAddr (only when escrow is enabled and the request supplies
	// one). Catches a single funded account abusing reserve from many
	// IPs. Skipped when PayerAddr is empty. Default rps 5, burst 10.
	ReservePerAccount RateLimitBucket `yaml:"reserve_per_account"`

	// LLMPerIP throttles /v1/chat/completions and /v1/responses by
	// client IP. Defense-in-depth on top of the MaxActiveTickets cap;
	// rejects floods before the envelope decrypt + admission tag
	// check. Default rps 5, burst 20.
	LLMPerIP RateLimitBucket `yaml:"llm_per_ip"`

	// DiscoveryPerIP throttles /v1/models, /v1/models/{id},
	// /v1/zs/details, and /v1/zs/attestation by client IP.
	// Loose default (these are read-only and cheap): rps 20, burst
	// 40. /healthz, /livez and /metrics are exempt from this bucket so
	// readiness/liveness probes and Prometheus scrapes don't trip it.
	DiscoveryPerIP RateLimitBucket `yaml:"discovery_per_ip"`

	// RelayPerIP throttles /v1/zs/relay (transport-privacy
	// forwarding, SPEC.md § 3f) by client IP. The per-IP rate bucket
	// guards request rate; the held-connection count is bounded
	// separately by the server's relay concurrency semaphore. Default
	// rps 10, burst 20 — a relay carries forwarded traffic for many
	// clients, so it sits between the reserve and discovery buckets.
	RelayPerIP RateLimitBucket `yaml:"relay_per_ip"`

	// AttestationNonce limits `GET /v1/zs/attestation?nonce=…`. Each such
	// request mints a TDX quote through the guest agent that the refresh loop
	// also uses; every other discovery request is served from cache.
	//
	// One bucket for the whole node (the limiter key is ""): requests arrive
	// through relays, so the client IP is the relay's, and a per-IP bucket
	// would throttle each relay rather than each caller. Draining it blocks
	// only challenged requests; the unchallenged bundle stays available.
	//
	// Default rps 1, burst 5. Setting
	// zs.rate_limits.enabled: false, or zeroing this bucket, removes the
	// limit; tee.MaxNonceMints still caps concurrent challenged mints at 2.
	// The reference proxy and client do not send challenges yet.
	AttestationNonce RateLimitBucket `yaml:"attestation_nonce"`
}

// RateLimitBucket is the (RPS, Burst) configuration of a single named
// bucket. Either field at zero disables that bucket — useful for
// turning off, say, ReservePerAccount while keeping ReservePerIP on.
type RateLimitBucket struct {
	RPS   float64 `yaml:"rps"`
	Burst int     `yaml:"burst"`
}

// Enabled reports whether the bucket should be wired in. Both fields
// must be positive; either at zero is treated as "disabled".
func (b RateLimitBucket) Enabled() bool {
	return b.RPS > 0 && b.Burst > 0
}

// Active reports whether the limiter should be wired in. Returns
// false when the master switch is explicitly disabled
// (`enabled: false`), even if individual buckets are populated.
// Otherwise returns true iff at least one bucket has positive
// (RPS, Burst). With defaults() populated, the "no buckets" branch is
// only reachable when an operator both leaves the master switch on
// and zeroes out every bucket — almost certainly a misconfiguration,
// but we treat it the same as "off" rather than failing closed.
//
// Named Active() rather than Enabled() to avoid colliding with the
// Enabled field (Go forbids a field and method sharing a name).
func (c RateLimitsConfig) Active() bool {
	if c.Enabled != nil && !*c.Enabled {
		return false
	}
	return c.ReservePerIP.Enabled() ||
		c.ReservePerAccount.Enabled() ||
		c.LLMPerIP.Enabled() ||
		c.DiscoveryPerIP.Enabled() ||
		c.RelayPerIP.Enabled() ||
		c.AttestationNonce.Enabled()
}

// ModelConfig is the operator's per-model declaration: pricing, the
// defense-in-depth sizing / modalities ceiling, and the per-model
// concurrency cap. Entries live under HayaiConfig.Models keyed by
// model id. All sub-fields are optional — see the field comments.
type ModelConfig struct {
	// Pricing is the per-model rate. nil or `{}` (placeholder) means
	// "inherit DefaultPricing" — valid only when DefaultPricing is set,
	// rejected at startup otherwise. An explicit `{input_rate: 0,
	// output_rate: 0}` is a deliberately free model (it never inherits
	// the default). See ModelPricing and ResolveModelPricing.
	Pricing *ModelPricing `yaml:"pricing,omitempty"`

	// Context is the per-model defense-in-depth ceiling for reserve
	// requests (context window, max output tokens, modalities). The
	// proxy is the primary sizing gatekeeper; this entry exists so a
	// misconfigured proxy (or a malicious client bypassing the proxy)
	// cannot force the operator to attempt an oversize request.
	// Absence (nil) means "unbounded for this model" — matches the
	// proxy's no-capacity-declared no-op behavior so the rollout stays
	// incremental. Reserve falls back to upstream-discovered metadata
	// when this is nil.
	Context *ModelContextConfig `yaml:"context,omitempty"`

	// Coordinates is the optional operator-declared model taxonomy (family /
	// parameter size / quantization / finetune variant) advertised on
	// /v1/zs/details. Advisory only — never gates routing/settlement.
	// Config wins over runner-discovered (LM Studio) and HF-Hub-discovered
	// coordinates (same config-wins-discovery-fills-gaps precedence as
	// Reasoning/ToolUse). nil ⇒ rely on discovery / client-side name parsing.
	// See SPEC §3c (?expand=coordinates).
	Coordinates *CoordinatesConfig `yaml:"coordinates,omitempty"`

	// Source is the model's canonical source pointer — a scheme-tagged link to
	// the public artifact this id IS ("hf:org/model[@revision]"; future schemes
	// e.g. "oci:" reserved). It is the canonical cross-operator identity key:
	// two operators declaring the same Source cluster under one name in the
	// picker regardless of how each spelled the wire id. It also keys the
	// deep-path HF coordinate enrichment (hfRepoRef), so declaring it makes a
	// renamed/local id (e.g. an LM Studio key) resolvable on HF.
	//
	// Under the hard provenance gate (always on — see ProvenanceConfig) a
	// non-frontier model MUST declare a well-formed source or it is dropped from
	// the advertised catalog. Closed-weights frontier models have no HF repo and
	// pass via the whitelist instead (internal/provenance). Image-route models
	// (those with an Image block) are EXEMPT from the gate — their identity is
	// the declared image backend/workflow, not an HF weights repo — so a source
	// is optional for them (declare an hf: one only to enable grouping / HF
	// coordinates). A declared-but-malformed source is still a config error for
	// every model.
	//
	// Operator-ATTESTED, not proven: it does not verify the served bytes match
	// the referenced artifact (a quant/finetune/lie is undetectable here). The
	// HF-resolution check only confirms the repo exists; the weights digest is
	// the anti-lie signal (it cross-checks the served bytes against this Source).
	// Advisory in routing — the wire `model` string stays the
	// routing/billing/signing key. See model_identity.md "Provenance gate".
	Source string `yaml:"source,omitempty"`

	// Weights is the optional per-model weights-integrity declaration: the
	// local file set the node hashes into an advisory weights_digest, an
	// independent public reference (hf:org/model@revision, never hashed), and
	// an optional precomputed digest pin (the tier-3 / CVM-baked seam). Absent
	// (nil) ⇒ the node falls back to the provider's local weight path
	// (provider: local → llm.local.models[].model_path) or marks the model
	// unverifiable (remote/image providers expose no bytes). Advisory only —
	// it never gates routing/admission/settlement. See WeightsConfig and
	// SPEC §3c (?expand=digest).
	Weights *WeightsConfig `yaml:"weights,omitempty"`

	// MaxActiveTickets caps concurrent admitted work for this model
	// specifically. 0 (unset) means "use the global
	// HayaiConfig.MaxActiveTickets as the per-model default". Each
	// model's pool is independent — there is no shared cross-model
	// ceiling. See MaxActiveTicketsFor.
	MaxActiveTickets int `yaml:"max_active_tickets,omitempty"`

	// PayerSlotCap overrides the per-payer concurrent-slot cap for this
	// model. 0 (unset) inherits the global HayaiConfig.PayerSlotCap. See
	// PayerSlotCapFor.
	PayerSlotCap int `yaml:"payer_slot_cap,omitempty"`

	// ExpiresAfter overrides the default ticket lifetime for this
	// model. It drives the signed Ticket.ExpiresAt — the contract's
	// "all settlement done by this time" deadline that gates
	// refund_inactive. Zero (unset) means inherit
	// zs.default_expires_after (5m by default).
	//
	// This is independent of the open-call admission window
	// (zs.ticket_ttl, default 5s) which controls how long the
	// client has to submit a sealed request after reserve.
	// expires_after is the longer settlement-complete deadline — set
	// it to the worst-case reserve→serve→settle duration for this
	// model class, padded for queueing and lapse grace.
	//
	// Typical values:
	//   - chat models: leave unset (inherit zs.default_expires_after, 5m)
	//   - SDXL image-gen: 10-15m
	//   - flux-dev / heavier image-gen: 20-30m
	//   - Sora-style video: 30-60m+
	//
	// The settlement driver's lapse-grace buffer (default 5min)
	// layers on top of ExpiresAt before the contract's refund_inactive
	// becomes reachable, so expires_after should still leave headroom
	// for the operator's settle txn to land. See ExpiresAfterFor.
	ExpiresAfter time.Duration `yaml:"expires_after,omitempty"`

	// Image is the per-model image-generation backend spec. Non-nil
	// declares this model serves /v1/images/generations through the
	// configured ImageLLM provider. Models with Image set are routed
	// through the image-gen path; models with Image unset stay on
	// /v1/chat/completions and /v1/responses as today. A model can
	// not currently serve both — declare separate model ids if needed.
	Image *ImageConfig `yaml:"image,omitempty"`

	// ImageTools declares that this CHAT model offers the
	// zs_image_generation / zs_image_edit built-in tools on
	// /v1/responses. It is mutually exclusive with Image — a model
	// id is either a chat model (may carry ImageTools) or a dedicated
	// image-route model (carries Image), never both. Each enabled sub-tool
	// names an existing image-route model id to dispatch into and an
	// image_rate (microUSDC per produced image, size-aware).
	// Non-nil/enabled entries make advertisedModels publish the matching
	// ImageToolRateMicroUSDC / ImageEditToolRateMicroUSDC on this chat model's
	// discovery entry, which the proxy uses to size the reserve from the
	// client's tool_budgets. See ImageToolsFor.
	ImageTools *ImageToolsConfig `yaml:"image_tools,omitempty"`

	// ToolPricing is the optional per-model override of the provider-wide
	// zs.tool_pricing default (deep-merged by Config.ResolveToolPricing —
	// per-model entries/knobs win). Prices vendor server-side tools and node zs_
	// built-ins for this model. nil ⇒ inherit the provider default. See
	// ToolPricingConfig.
	ToolPricing *ToolPricingConfig `yaml:"tool_pricing,omitempty"`
}

// ImageToolsConfig declares a chat model's hayai image-tool offerings.
// Either sub-tool may be nil (not offered). See ImageToolConfig.
type ImageToolsConfig struct {
	Generation *ImageToolConfig `yaml:"generation,omitempty"`
	Edit       *ImageToolConfig `yaml:"edit,omitempty"`
}

// ImageToolConfig is one image built-in tool's per-chat-model knobs.
//
// Model is the id of a configured image-route model (one with an `image:`
// block) the tool dispatches into — the LLM never names it, so its ids
// don't leak into prompts. MaxN is the operator's hard ceiling on n per call
// (defense-in-depth on top of the proxy-sized budget); 0 means inherit the
// referenced image model's MaxN — read it through EffectiveMaxN, which applies
// that inheritance.
//
// Enabled is the usual tri-state pointer (nil ⇒ false here — a tool is
// opt-in). IsEnabled is the canonical reader.
type ImageToolConfig struct {
	Enabled *bool  `yaml:"enabled,omitempty"`
	Model   string `yaml:"model"`
	// Rate is the per-tool billing basis: USD for one 1024²-standard image
	// produced by this tool, billed in microUSDC and scaled per produced image
	// by imageprice.Factor(size, quality). REQUIRED (and must be > 0) when the
	// tool is enabled — there is no free image tool; the validator rejects an
	// enabled tool without a positive rate.
	Rate *float64 `yaml:"image_rate,omitempty"`
	// MaxSize / MaxQuality cap the size + quality the model may request via this
	// tool mid-loop; ExecuteImage clamps the model's choice down to these and
	// bills the clamped value. Empty ⇒ the 1024²-standard reference cap. yaml
	// max_size / max_quality.
	MaxSize    string `yaml:"max_size,omitempty"`
	MaxQuality string `yaml:"max_quality,omitempty"`
	// DefaultSize / DefaultQuality fill in the size / quality when the model
	// omits them. DefaultSize is additionally a FLOOR: a smaller request is
	// raised to it (by area, preserving aspect), and a bare aspect ratio is
	// resolved to pixels at its area — see imagecommon.EffectiveSizeQuality.
	// Otherwise a model could name a cheap size against a tier-pinned backend
	// and pay a quarter for an image it renders at full size anyway. The
	// MaxSize/MaxQuality clamp still applies last. Optional; unset ⇒ no floor,
	// no ratio resolution, and the backend's own default. Mirrors the dedicated
	// image route (ImageConfig): set both default_size and max_size to
	// "2048x2048" to pin an xAI tool to the 2k tier. (The edit tool has no
	// quality knob, so default_quality applies to generation only — see
	// IsEdit.)
	DefaultSize    string `yaml:"default_size,omitempty"`
	DefaultQuality string `yaml:"default_quality,omitempty"`
	MaxN           int    `yaml:"max_n,omitempty"`

	// IsEdit marks this as the `edit` sub-tool. Stamped by Load (never read
	// from YAML) because the edit tool has NO quality knob — zs_image_edit
	// always renders the standard tier and reports Quality "" — so its cap and
	// advertised base must ignore max_quality/default_quality. Without this,
	// `max_quality: high` on an edit block reserved 4× what the tool could ever
	// bill, locking payer funds that were then refunded at settle.
	IsEdit bool `yaml:"-"`

	// InheritedMaxN is the referenced image model's max_n, stamped by Load (not
	// read from YAML) so EffectiveMaxN can apply the documented "max_n: 0 ⇒
	// inherit" rule without a per-request map lookup — and without mutating
	// shared config from concurrent requests, which would race.
	//
	// Exported for the same reason IsEdit is: tests outside this package build
	// ImageToolConfig literals directly, bypassing Load, and a stamp they can't
	// set is a stamp they'd silently test the wrong value of.
	InheritedMaxN int `yaml:"-"`
}

// EffectiveMaxN is the per-call ceiling on n for this tool: its own max_n, or
// the referenced image model's when the tool leaves it 0 (the documented
// inheritance). 0 means no clamp — the referenced model didn't set one either.
//
// Dispatch must use this, not the raw MaxN: ClampN(_, 0) DISABLES the clamp, so
// reading MaxN directly silently turned "inherit the model's ceiling" into "no
// ceiling at all" — the opposite of what the config documents.
func (c *ImageToolConfig) EffectiveMaxN() int {
	if c == nil {
		return 0
	}
	if c.MaxN > 0 {
		return c.MaxN
	}
	return c.InheritedMaxN
}

// billingQuality returns the quality tier this tool can actually bill at.
// The edit tool has no quality knob, so it is pinned to the standard tier
// regardless of what the operator configured.
func (c *ImageToolConfig) billingQuality(configured string) string {
	if c != nil && c.IsEdit {
		return ""
	}
	return configured
}

// IsEnabled reports whether this image tool is turned on. Unlike the
// builtin-tools tri-state (default-on), an image tool defaults OFF — it
// requires explicit enablement plus a valid Model + a billing basis.
func (c *ImageToolConfig) IsEnabled() bool {
	return c != nil && c.Enabled != nil && *c.Enabled
}

// HasRate reports whether an image_rate is configured. The validator requires
// a positive rate on every enabled tool, so this is effectively "configured".
func (c *ImageToolConfig) HasRate() bool { return c != nil && c.Rate != nil }

// RateMicroUSDC is this tool's per-1024²-standard image rate in microUSDC
// (ceil(usd × 1e6)); 0 only when no rate is set.
func (c *ImageToolConfig) RateMicroUSDC() uint64 {
	if c == nil {
		return 0
	}
	return usdToMicroUSDC(c.Rate)
}

// Pinned default size/quality caps for a rate-basis image tool when the
// operator leaves them unset (SPEC.md "In-loop image tools"). A cap is
// load-bearing on the rate basis — without one the model
// could request a bigger image than the reserve covered — so it always
// resolves to at least the 1024²-standard reference.
const (
	defaultImageToolMaxSize    = "1024x1024"
	defaultImageToolMaxQuality = "medium"
)

// EffectiveMaxSize / EffectiveMaxQuality resolve the per-tool size/quality cap,
// defaulting to the pinned 1024²-standard reference on the rate basis. Used for
// the advertised cap, the reserve sizing, and the dispatch clamp so all three
// agree.
func (c *ImageToolConfig) EffectiveMaxSize() string {
	if c.MaxSize != "" {
		return c.MaxSize
	}
	return defaultImageToolMaxSize
}

func (c *ImageToolConfig) EffectiveMaxQuality() string {
	if c.MaxQuality != "" {
		return c.MaxQuality
	}
	return defaultImageToolMaxQuality
}

// CapMicroUSDC is the worst-case microUSDC cost of one image this tool may
// produce: RateMicroUSDC × Factor(EffectiveMaxSize, EffectiveMaxQuality). It is
// the value advertised on /v1/zs/details and the per-image figure the
// reserve sizes against (max_n × cap). 0 only when no rate is set.
func (c *ImageToolConfig) CapMicroUSDC() uint64 {
	if !c.HasRate() {
		return 0
	}
	return imageprice.PerImageMicroUSDC(c.RateMicroUSDC(),
		c.EffectiveMaxSize(), c.billingQuality(c.EffectiveMaxQuality()))
}

// BaseMicroUSDC is the microUSDC cost of the image this tool produces when the
// model specifies no size/quality — the REPRESENTATIVE price, advertised on
// /v1/zs/details as image_tool_base_micro_usdc so a client can show what an
// image typically costs (and a base→cap range when the operator's ceiling sits
// above its default).
//
// It resolves default_size/default_quality and then the cap exactly as the
// dispatch clamp does (imagegen/imageedit fill the default, then ClampSize /
// ClampQuality against EffectiveMax*), so the advertised figure is the one the
// tool actually bills rather than a notional 1024²-standard price the operator
// may never produce: pinning a tool to the 2k tier (default_size = max_size =
// "2048x2048") means every image costs 4× the per-1024² `image_rate`, and
// advertising the raw rate understated it by that same 4×.
//
// With no default_size/default_quality this is the 1024²-standard reference,
// i.e. RateMicroUSDC() — identical to what was advertised before. Always
// ≤ CapMicroUSDC(), since the default clamps to the same cap.
func (c *ImageToolConfig) BaseMicroUSDC() uint64 {
	if !c.HasRate() {
		return 0
	}
	size, quality := imagecommon.EffectiveSizeQuality(
		"", "", c.DefaultSize, c.EffectiveMaxSize(),
		c.billingQuality(c.DefaultQuality), c.billingQuality(c.EffectiveMaxQuality()))
	return imageprice.PerImageMicroUSDC(c.RateMicroUSDC(), size, quality)
}

// ModelPricing is one entry in the per-model rate table used by the
// reserve endpoint, or the catch-all DefaultPricing. Rates are USD per
// 1,000,000 tokens — the unit most AI providers quote pricing in (e.g.
// 0.15 = $0.15 / 1M tokens, OpenAI gpt-4o-mini input). The node
// converts these to microUSDC per 1M tokens at reserve time (USDC has 6
// decimals and is dollar-pegged, so the conversion is a straight
// ceil(usd_per_1m * 1_000_000)) and pins the resulting microUSDC rate
// into the signed ticket — so settlement uses the same pinned rate the
// contract escrows against.
//
// The rates are pointers so the validator can tell a key the operator
// actually set from one they omitted: an entry with BOTH fields absent
// (YAML `{}` / `~`) is not a price — it's a "use the default"
// placeholder, valid only when zs.default_pricing is set, and
// rejected at startup otherwise. A free model must be stated
// explicitly: `input_rate: 0` and `output_rate: 0`. (An entry that
// sets one side and omits the other treats the omitted side as 0 — it
// fully specifies a price, the operator just wrote the short form.)
type ModelPricing struct {
	InputRate  *float64 `yaml:"input_rate"`
	OutputRate *float64 `yaml:"output_rate"`
	// CacheReadRate is the optional USD-per-1M rate for the cached-read subset
	// of the prompt (tokens an upstream served from a prefix/prompt cache). nil
	// (omitted) resolves to InputRate — i.e. no discount, byte-identical to
	// pre-cache billing. An explicit 0 means free cached reads. Like InputRate/
	// OutputRate it is *float64 so "unset" is distinguishable from "0". It is
	// NOT part of isPlaceholder — a placeholder is keyed on the two primary
	// rates being unset; a stray cache_read_rate alone is meaningless (nothing
	// to discount) and rides the placeholder/inherit path.
	CacheReadRate *float64 `yaml:"cache_read_rate"`

	// LongContext, when set, adds the operator's long-context (high) pricing tier
	// — the context-size cliff xAI (Grok) bills with: a prompt at/above
	// LongContext.ThresholdTokens input tokens is billed at the high rates for the
	// whole request (input, cached, and output). Absent (nil) ⇒ flat pricing,
	// today's behavior. It is NOT part of isPlaceholder — a placeholder is keyed on
	// the two primary rates being unset, and a long_context on an otherwise-empty
	// (placeholder) block is meaningless (there is no base tier to surcharge from),
	// so validate() rejects it rather than silently inheriting the default's tier.
	// See pricing.IsLongContext, LongContextPricing, and SPEC.md §3a.
	LongContext *LongContextPricing `yaml:"long_context"`
}

// LongContextPricing is the high (long-context) tier hung off ModelPricing (and
// default_pricing). ThresholdTokens is the prompt-token count at/above which the
// tier applies; InputRate/OutputRate are required and must be >= their base
// counterparts (a surcharge, not a discount). CacheReadRate follows the base
// cache-read rule: nil resolves to the high InputRate (no high-tier discount), an
// explicit value <= the high InputRate is a genuine high-tier discount. All rates
// are USD per 1,000,000 tokens, like the base rate card. validateLongContextPricing
// enforces the invariants; a tier on a fully-free model (both base rates 0) is
// rejected (nothing to surcharge).
type LongContextPricing struct {
	ThresholdTokens uint64   `yaml:"threshold_tokens"`
	InputRate       *float64 `yaml:"input_rate"`
	OutputRate      *float64 `yaml:"output_rate"`
	CacheReadRate   *float64 `yaml:"cache_read_rate"`
}

// Rate is a tiny helper for constructing a ModelPricing literal in
// code/tests: `ModelPricing{InputRate: config.Rate(0.15), ...}`.
func Rate(v float64) *float64 { return &v }

// isPlaceholder reports whether the entry sets no rate at all — the
// "inherit the default" YAML `{}` form. (Distinct from an explicit
// {input_rate: 0, output_rate: 0}, which sets both.)
func (p ModelPricing) isPlaceholder() bool { return p.InputRate == nil && p.OutputRate == nil }

// resolved collapses the entry to concrete rates, substituting 0 for an
// omitted side. Only meaningful on a non-placeholder entry.
func (p ModelPricing) resolved() ResolvedPricing {
	r := ResolvedPricing{}
	if p.InputRate != nil {
		r.InputRate = *p.InputRate
	}
	if p.OutputRate != nil {
		r.OutputRate = *p.OutputRate
	}
	// cache_read_rate resolves to the (already-resolved) input rate when unset,
	// so a config that never mentions caching bills cached reads at the flat
	// input rate — no discount, identical to pre-cache behavior. An explicit 0
	// means free cached reads; any value <= InputRate is a genuine discount.
	if p.CacheReadRate != nil {
		r.CacheReadRate = *p.CacheReadRate
	} else {
		r.CacheReadRate = r.InputRate
	}
	// long_context (high) tier: resolve the threshold + high rates when configured.
	// The high cache-read rate follows the same unset-collapses-to-input rule as the
	// base, applied to the HIGH input rate. A tier with ThresholdTokens == 0 is
	// treated as no tier (validate() rejects that shape, so this is defensive).
	if p.LongContext != nil && p.LongContext.ThresholdTokens > 0 {
		lc := p.LongContext
		r.LongContextThresholdTokens = lc.ThresholdTokens
		if lc.InputRate != nil {
			r.LongContextInputRate = *lc.InputRate
		}
		if lc.OutputRate != nil {
			r.LongContextOutputRate = *lc.OutputRate
		}
		switch {
		case lc.CacheReadRate != nil:
			r.LongContextCacheReadRate = *lc.CacheReadRate
		case r.CacheReadRate < r.InputRate:
			// The base tier discounts cached reads but the operator didn't restate
			// the discount for the high tier. Carry it forward, scaled by the same
			// step-up the input rate takes, instead of collapsing to the high input
			// rate. Three reasons this is the right default rather than "no discount":
			//
			//   - It reproduces how these upstreams actually price. xAI's tier is a
			//     uniform 2x, so $0.30 base cache with a $2 -> $4 input step gives
			//     exactly its published $0.60.
			//   - It keeps the high rate ADVERTISED. A rate is only published when it
			//     is a strict discount on its own tier, so collapsing to the high
			//     input rate would emit nothing — and a payer still running a
			//     pre-9.3 verifier would then bound a high-tier ticket's cache-read
			//     rate against the BASE discount x RateMaxMultiple and refuse every
			//     one of them, silently dropping this node from their pool. The
			//     input/output legs survive such a verifier only because an exactly-2x
			//     surcharge lands on that boundary; a discounted cache leg has no such
			//     coincidence.
			//   - It cannot produce an incoherent rate. base_cache < base_input gives
			//     base_input > 0 (so no division by zero) and scaling both by the same
			//     factor preserves the strict inequality, so the result is always
			//     below the high input rate; the factor is >= 1, so it is also always
			//     >= the base cache rate.
			//
			// An operator who genuinely wants no high-tier discount has to say so
			// explicitly — and validateLongContextPricing rejects that, for the
			// rollover reason above.
			r.LongContextCacheReadRate = carryCacheDiscount(r.CacheReadRate, r.InputRate, r.LongContextInputRate)
		default:
			// No base discount to carry: unset collapses to the high input rate,
			// mirroring the base rule.
			r.LongContextCacheReadRate = r.LongContextInputRate
		}
	}
	return r
}

// carryCacheDiscount scales a base cached-read rate by the step-up the input
// rate takes into the high tier, so an operator who discounts cached reads keeps
// that discount above the threshold without restating it. Callers must have
// established baseCache < baseInput, which makes baseInput > 0 (no division by
// zero) and the factor >= 1.
//
// The product is rounded to 4 decimals — the precision real rate cards are
// quoted at — because it is the ONE value in ResolvedPricing that is computed
// rather than copied from config, and it flows into two places where float noise
// is visible: the advertised /v1/zs/details rate, and the config_hash (see
// policyLongContextFor). xAI's uniform 2x is already exact in binary, but an
// uneven step-up like 1.5x is not, and 0.6000000000000001 would advertise and
// sign a rate 1 microUSDC/1M off the operator's intent.
//
// Rounding is skipped when it would land at or above the high input rate.
// Staying STRICTLY below it is load-bearing, not cosmetic: advertisedModels
// emits the high cache-read rate only when it is a strict discount on the high
// input rate, so a value rounded up to equality would silently stop being
// published — reintroducing exactly the pre-9.3-verifier rollover failure this
// carry-forward exists to prevent. It would not be caught downstream:
// validatePricingRates rejects only cache > input, so equality loads fine and
// fails silently at the advertising layer. Only reachable when the base discount
// sits within a rounding step of the base input rate, and the exact product is
// always strictly below, so prefer it there.
func carryCacheDiscount(baseCache, baseInput, highInput float64) float64 {
	exact := baseCache * (highInput / baseInput)
	rounded := math.Round(exact*10000) / 10000
	if rounded >= highInput {
		return exact
	}
	return rounded
}

// ResolvedPricing is the concrete USD-per-1M rate set the reserve path
// works with — the placeholder/inherit indirection of ModelPricing has
// been collapsed. Both input/output 0 is a deliberately free model/node.
// CacheReadRate is always concrete (unset already collapsed to InputRate).
//
// The LongContext* fields carry the resolved high (long-context) tier:
// LongContextThresholdTokens == 0 means no tier (flat pricing) and the High rates
// are ignored; otherwise a request whose signed input_count reaches the threshold
// bills at the High rates for the whole request. EffectiveForInput collapses the
// tier to the flat InputRate/OutputRate/CacheReadRate for a given input_count.
type ResolvedPricing struct {
	InputRate     float64
	OutputRate    float64
	CacheReadRate float64

	LongContextThresholdTokens uint64
	LongContextInputRate       float64
	LongContextOutputRate      float64
	LongContextCacheReadRate   float64
}

// EffectiveForInput returns the ResolvedPricing whose flat InputRate/OutputRate/
// CacheReadRate are the ones that apply to a request with the given signed
// input_count: the base rates below the long-context threshold, the high-tier
// rates at/above it (pricing.IsLongContext — the identical boundary the payer-side
// verifier uses over the same signed count, so both agree deterministically).
// Everything downstream of reserve — the escrow ceiling, the min charge, and both
// ticket-pinning sites — reads the three flat rates, so collapsing the tier here
// once (after the context-window clamp has fixed input_count) flows the correct
// rates through unchanged. With no tier configured (LongContextThresholdTokens ==
// 0) it returns the receiver unchanged. The resolved tier metadata is preserved on
// the returned value so a caller can still tell which tier was applied.
func (r ResolvedPricing) EffectiveForInput(inputCount uint64) ResolvedPricing {
	if !pricing.IsLongContext(inputCount, r.LongContextThresholdTokens) {
		return r
	}
	eff := r
	eff.InputRate = r.LongContextInputRate
	eff.OutputRate = r.LongContextOutputRate
	eff.CacheReadRate = r.LongContextCacheReadRate
	return eff
}

// ResolveModelPricing returns the effective pricing for a model under
// the hayai config, applying the per-model Models[model].Pricing
// override on top of the optional DefaultPricing fallback. The
// eligible set is the caller's responsibility (it depends on provider
// discovery, which lives outside the config package); this function
// only resolves the rate.
//
// Resolution rules:
//
//   - Explicit Models[model].Pricing that sets at least one rate
//     (including `input_rate: 0, output_rate: 0` — a free model) wins
//     and is returned verbatim; the omitted side, if any, is 0.
//   - A dedicated image-route model (`image:`) with placeholder pricing
//     resolves to {0, 0} rather than inheriting: it produces no tokens and
//     is priced entirely by image_rate / image_edit_rate, so inheriting a
//     chat model's token rates would advertise (and pin on the ticket) a
//     price it can never bill.
//   - Any other placeholder pricing (entry present, `pricing` either
//     omitted or `{}` — neither rate set) inherits DefaultPricing if set;
//     without a default it is not servable (and validate() rejects such a
//     config at startup, so this only fires defensively).
//   - Model absent from Models returns DefaultPricing if set (which may
//     itself be {0, 0} — a free node), otherwise (zero, false).
//
// The boolean is the "model is servable" signal — false means reserve
// should respond with unsupported_model. A returned rate of {0, 0} with
// true is a deliberately free model/node, not an error.
func (h *HayaiConfig) ResolveModelPricing(model string) (ResolvedPricing, bool) {
	if entry, ok := h.Models[model]; ok {
		if entry.Pricing != nil && !entry.Pricing.isPlaceholder() {
			return entry.Pricing.resolved(), true
		}
		// Tokenless route: servable on zero token rates, never inherits.
		if entry.Image != nil {
			return ResolvedPricing{}, true
		}
		// Placeholder (nil or {}): inherit the default when one exists.
		if h.DefaultPricing != nil {
			return h.DefaultPricing.resolved(), true
		}
		return ResolvedPricing{}, false
	}
	if h.DefaultPricing != nil {
		return h.DefaultPricing.resolved(), true
	}
	return ResolvedPricing{}, false
}

// MaxActiveTicketsFor returns the concurrent-admission cap that applies
// to the given model. A non-zero per-model setting wins; otherwise the
// global HayaiConfig.MaxActiveTickets is the default. Each model runs
// its own independent pool — there is no shared cross-model ceiling.
func (h *HayaiConfig) MaxActiveTicketsFor(model string) int {
	if m, ok := h.Models[model]; ok && m.MaxActiveTickets > 0 {
		return m.MaxActiveTickets
	}
	return h.MaxActiveTickets
}

// PayerSlotCapFor returns the per-payer concurrent-slot cap for a model:
// the per-model override when set, else the global HayaiConfig.PayerSlotCap. A
// return <= 0 disables the per-payer cap for the model (the ticket store then
// only enforces the model-wide MaxActiveTickets).
func (h *HayaiConfig) PayerSlotCapFor(model string) int {
	if m, ok := h.Models[model]; ok && m.PayerSlotCap > 0 {
		return m.PayerSlotCap
	}
	return h.PayerSlotCap
}

// ExpiresAfterFor returns the ticket-lifetime duration to bake into
// Ticket.ExpiresAt for this model. A non-zero per-model ExpiresAfter
// wins; otherwise the global HayaiConfig.DefaultExpiresAfter applies
// (5m by default). A directly-constructed HayaiConfig that left
// DefaultExpiresAfter unset falls back to TicketTTL, so callers that
// build the struct by hand keep the pre-default behavior.
//
// This drives the signed-into-the-ticket expiry (what the contract
// reads to gate refund_inactive). It is NOT the local admission
// window — that's HayaiConfig.TicketTTL applied uniformly to every
// model. See ModelConfig.ExpiresAfter for the typical-value table.
func (h *HayaiConfig) ExpiresAfterFor(model string) time.Duration {
	if m, ok := h.Models[model]; ok && m.ExpiresAfter > 0 {
		return m.ExpiresAfter
	}
	if h.DefaultExpiresAfter > 0 {
		return h.DefaultExpiresAfter
	}
	return h.TicketTTL
}

// ModelContextFor returns the per-model defense-in-depth sizing /
// modalities ceiling, if the operator declared one. The boolean is
// true when Models[model] exists AND carries a non-nil Context — a
// declared model without a Context entry returns (zero, false) so
// callers fall back to upstream-discovered metadata.
func (h *HayaiConfig) ModelContextFor(model string) (ModelContextConfig, bool) {
	if m, ok := h.Models[model]; ok && m.Context != nil {
		return *m.Context, true
	}
	return ModelContextConfig{}, false
}

// CoordinatesFor returns the per-model operator-declared taxonomy when set.
// The boolean is true when the model exists AND carries a non-nil Coordinates
// block. Mirrors ModelContextFor/ImageModelFor. Advisory — callers overlay it
// on discovery (config wins) and never gate routing/settlement on it.
func (h *HayaiConfig) CoordinatesFor(model string) (CoordinatesConfig, bool) {
	if m, ok := h.Models[model]; ok && m.Coordinates != nil {
		return *m.Coordinates, true
	}
	return CoordinatesConfig{}, false
}

// WeightsFor returns the per-model operator-declared weights-integrity block
// when set. The boolean is true when the model exists AND carries a non-nil
// Weights block. Mirrors CoordinatesFor/ImageModelFor — it is the raw declared
// lookup; the provider-aware resolution (local model_path fallback, the
// local-vs-remote unverifiable decision) lives in Config.WeightsSourceFor.
// Advisory — callers never gate routing/settlement on it.
func (h *HayaiConfig) WeightsFor(model string) (WeightsConfig, bool) {
	if m, ok := h.Models[model]; ok && m.Weights != nil {
		return *m.Weights, true
	}
	return WeightsConfig{}, false
}

// SourceFor returns the per-model declared canonical source pointer
// ("hf:org/model[@revision]") when set. The boolean is true when the model
// exists AND carries a non-empty Source. It is the canonical identity key
// (provenance gate + cross-operator grouping + deep-path HF enrichment); an
// upstream-discovered id (no config entry) returns ("", false).
func (h *HayaiConfig) SourceFor(model string) (string, bool) {
	if m, ok := h.Models[model]; ok && m.Source != "" {
		return m.Source, true
	}
	return "", false
}

// SourceIsInferred reports whether this model's source was GUESSED by Load from
// an org/model-shaped wire id (inferModelSources) rather than declared in YAML
// or attached from the curated frontier map.
//
// The distinction matters exactly once: when a runner also reports a source for
// the same model. The guess is syntactic — it assumes a slash in the wire id
// separates an HF org from an HF repo — and Kronk is the runtime where that is
// reliably wrong, in both of its id eras. Its ids are
// "<org>/<file stem>[/<profile>]" from v1.31.4 and "<file stem>[/<profile>]"
// before it, and the HF repo is neither segment: it is the file's parent
// directory, typically "…-GGUF". So the two-segment shape guesses
// "hf:<org>/<file stem>" and the profile shape guesses
// "hf:<file stem>/<profile>", and BOTH are well-formed refs naming a repo that
// does not exist — which passes the gate and then buckets the model away from
// every peer serving the same weights. (v1.31.4 widened this: a bare stem was
// unguessable and simply dropped, where the canonical id fails open instead.) A
// runner-derived ref is read off the operator's own on-disk layout, so it is the
// better answer whenever both exist — see Server.resolveModelSource, the one
// place that arbitrates.
//
// A source the operator wrote (or the frontier map attached) is never inferred
// and always wins.
func (h *HayaiConfig) SourceIsInferred(model string) bool {
	return h.inferredSources[model]
}

// ImageModelFor returns the per-model image-generation spec when the
// operator declared one. The boolean is true when the model exists
// AND carries a non-nil Image entry.
func (h *HayaiConfig) ImageModelFor(model string) (ImageConfig, bool) {
	if m, ok := h.Models[model]; ok && m.Image != nil {
		return *m.Image, true
	}
	return ImageConfig{}, false
}

// IsImageModel is the cheap servable-shape gate for the
// /v1/images/generations route: true only when the model has a
// declared image backend spec.
func (h *HayaiConfig) IsImageModel(model string) bool {
	_, ok := h.ImageModelFor(model)
	return ok
}

// TextModelIDs returns the sorted ids of operator-declared models served over
// the TEXT route — everything except a dedicated image model.
//
// It is the set the ACI/1 catalog gate holds to require_upstream_providers,
// which is why the image exclusion matters: `image_llm` is a separate backend
// the operator points somewhere else entirely, so asking the chat gateway's
// catalog about an image model's routing gets an absent-model refusal about a
// model that gateway was never meant to serve.
func (h *HayaiConfig) TextModelIDs() []string {
	ids := make([]string, 0, len(h.Models))
	for id, m := range h.Models {
		if m.Image == nil {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// ImageModelIDs returns the sorted ids of operator-declared image
// models. Used by discovery / server setup.
func (h *HayaiConfig) ImageModelIDs() []string {
	ids := make([]string, 0, len(h.Models))
	for id, m := range h.Models {
		if m.Image != nil {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// ImageToolsFor returns the chat model's image-tool config when it
// declared one. The boolean is true when the model exists AND carries a
// non-nil ImageTools entry.
func (h *HayaiConfig) ImageToolsFor(model string) (ImageToolsConfig, bool) {
	if m, ok := h.Models[model]; ok && m.ImageTools != nil {
		return *m.ImageTools, true
	}
	return ImageToolsConfig{}, false
}

// ImageToolConfigFor returns the enabled image-tool sub-config (generation or
// edit) for a chat model, so callers can read its billing basis (HasRate /
// RateMicroUSDC / MaxSize / MaxQuality). ok=false when the chat model doesn't
// offer that tool.
func (h *HayaiConfig) ImageToolConfigFor(chatModel string, edit bool) (*ImageToolConfig, bool) {
	it, found := h.ImageToolsFor(chatModel)
	if !found {
		return nil, false
	}
	sub := it.Generation
	if edit {
		sub = it.Edit
	}
	if !sub.IsEnabled() {
		return nil, false
	}
	return sub, true
}

// HasImageTools reports whether any configured model offers at least one
// hayai image tool. Used by buildToolRegistry to decide whether to
// register the image tools at all.
func (h *HayaiConfig) HasImageTools() bool {
	for _, m := range h.Models {
		if m.ImageTools == nil {
			continue
		}
		if m.ImageTools.Generation.IsEnabled() || m.ImageTools.Edit.IsEnabled() {
			return true
		}
	}
	return false
}

// defaultMinChargeOutputTokens is the default for MinChargeConfig.OutputTokens
// — the reference output-token count below which a successful response
// is billed as if it had produced this many output tokens (at the
// ticket's output rate). 1000 keeps tiny responses from settling at ~0
// microUSDC while staying negligible against any realistic per-request
// cost. It is the configurable successor to the formerly hard-coded
// 1000-token output floor.
const defaultMinChargeOutputTokens uint64 = 1_000

// MinChargeConfig is the per-request minimum-charge policy. The node
// pins min_price = max of two components onto every paid-model ticket:
//
//   - OutputTokens — a successful response bills as if it produced at
//     least this many output tokens (at the ticket's output rate), so a
//     tiny completion never settles for ~0 microUSDC. 0 disables this
//     component. Default 1000 (see defaultMinChargeOutputTokens). Self-
//     gating: a model whose output rate is 0 contributes 0 here.
//   - AlgoTxns — recover the operator's per-request Algorand network-fee
//     burden. Expressed as a count of minTxnFee units (1,000 µALGO
//     each); the node converts it to microUSDC at the cached ALGO/USD
//     oracle reading at reserve time (`ceil(algo_txns * 1000 * algoUSD)`).
//     0 = disabled (default). Recommended when enabling: 7. The operator
//     pays the whole open() + atomic settle() flow's fees via fee pooling:
//     open()   — 2 minTxnFee: the usdcPayment + open AppCall group (the
//     former per-open HAY staking-discount inner is gone — the discount
//     is retired).
//     settle() — 5 minTxnFee on a paid steady-state settle: the
//     operator + payer co-signed outers, plus the 3 USDC
//     disbursement inners (refund, payout, treasury fee), with
//     no op-up. The fee is sized to the inners that actually
//     fire, so a free model settles at 2 and a zero-charge
//     failed request at 3; it exceeds 5 only on a node's first
//     settles of a UTC day, which fund one op-up to advance its
//     daily-revenue ring, or more after a multi-day idle.
//     ⇒ 2 + 5 = 7. See SPEC.md §3a "Settlement asset model". Applies only
//     to paid models (resolved rates not both 0); oracle outage at reserve
//     time silently disables this component for that cycle.
//   - Lamports — the Solana rail's counterpart of AlgoTxns, a lamport budget
//     converted at the SOL/USD reading (`ceil(lamports * solUSD / 1000)`
//     microUSDC). A raw amount rather than a count of fee units: a Solana
//     fee is per signature plus a priority fee, which no one unit covers.
//     Each rail refuses the other's field.
//
// Settlement clamps amount_charged UP to min_price on non-zero usage;
// the (0,0) inference-failure short-circuit still bills 0 (refund in
// full) regardless. With AlgoTxns=0 and OutputTokens=1000 the node
// behaves exactly like a pre-MinCharge deployment. See SPEC.md §3a
// "Minimum charge".
type MinChargeConfig struct {
	OutputTokens uint64 `yaml:"output_tokens"`
	AlgoTxns     uint64 `yaml:"algo_txns"`
	Lamports     uint64 `yaml:"lamports"`
}

// defaultReserve* are the ReserveConfig defaults (seeded in defaults()).
const (
	defaultReserveInputBudgetTolerance        = 0.10
	defaultReserveToolHeadroom         uint64 = 4000
)

// ReserveConfig tunes realistic reserve sizing (the tool-loop headroom
// it advertises) and the inference-time input-budget enforcement that makes
// shrinking the reserve safe. See SPEC.md §3a "Input-token bound" and
// "Inference-time input-budget enforcement".
type ReserveConfig struct {
	// EnforceInputBudget gates the inference-time input-budget check.
	// Defaults ON: a plain request whose decrypted body exceeds the reserved
	// input_count is rejected before any upstream call (sealed, zero-cost),
	// and a tool loop is cut off at the budget boundary — the user still gets
	// a final answer synthesized from the tool results gathered so far. It is
	// the operator's protection against a payer that under-declares
	// input_count. Set false to opt out (a trusted single-user node, or to run
	// "monitor mode" — over-budget requests are metered on
	// zs_reserve_input_budget_over_total and logged but still served, so you
	// can size the real rate); the node logs a startup WARN in that state.
	EnforceInputBudget bool `yaml:"enforce_input_budget"`

	// InputBudgetTolerance is the fractional slack the measured input may
	// exceed the reserved input_count by before it counts as over-budget —
	// it absorbs estimator jitter between the caller's sizing and the node's
	// re-measurement. Default 0.10 (10%). Read clamped to [0, 1].
	InputBudgetTolerance float64 `yaml:"input_budget_tolerance"`

	// ToolHeadroomPerIteration is the per-tool-loop-iteration input-token
	// headroom the node ADVERTISES on /v1/zs/details so callers size
	// input_count = body_bound + max_tool_iterations × this for tool-carrying
	// requests. The operator sizes it from its own tools' typical result
	// size (e.g. web_read's max_bytes). The node does not add it itself
	// (callers do); advisory only. Default 4000.
	ToolHeadroomPerIteration uint64 `yaml:"tool_headroom_per_iteration"`
}

// EffectiveTolerance returns InputBudgetTolerance clamped to [0, 1] so a
// misconfigured value can't invert or explode the budget check.
func (r ReserveConfig) EffectiveTolerance() float64 {
	if r.InputBudgetTolerance < 0 {
		return 0
	}
	if r.InputBudgetTolerance > 1 {
		return 1
	}
	return r.InputBudgetTolerance
}

// OracleConfig controls the live ALGO/USD price feed. A background
// refresher fetches the price every RefreshInterval and caches it.
// Oracle outage at reserve time is **non-fatal**: once the cache is
// older than MaxStaleness (or has never been populated), the node still
// issues tickets, but pins `algo_usd_price = 0` in the reserve response
// and disables the µALGO component of the per-request minimum charge
// (HayaiConfig.MinCharge.AlgoTxns) for that cycle — the token component
// (MinCharge.OutputTokens) is config-only and survives. In-flight
// pricing is unaffected since rates and min_price are pinned at reserve.
// The oracle is the *only* dependency the minimum charge has on live
// market data; inference rates themselves convert USD → microUSDC
// directly (USDC is dollar-pegged with 6 decimals, so the conversion is
// `ceil(usd_per_1m * 1_000_000)`).
//
// MinAlgoUSD guards against a stale or corrupt fetch that returns a
// near-zero price (which would explode the resulting µA rate). On the
// Solana rail the oracle reads SOL/USD, and min_algo_usd floors that price;
// $0.01 is as safe a floor for SOL as for ALGO. HTTPTimeout bounds a single fetch. Endpoint is an optional override
// for tests and self-hosted mirrors; when empty the CoinGecko simple-
// price URL is used.
type OracleConfig struct {
	Source          string        `yaml:"source"`           // only "coingecko" for now
	RefreshInterval time.Duration `yaml:"refresh_interval"` // default 30s
	MaxStaleness    time.Duration `yaml:"max_staleness"`    // default 5m
	MinAlgoUSD      float64       `yaml:"min_algo_usd"`     // default 0.01
	HTTPTimeout     time.Duration `yaml:"http_timeout"`     // default 10s
	Endpoint        string        `yaml:"endpoint"`         // optional override
}

// SigningBalanceConfig tunes the background poller that reads the hot signing
// address's on-chain ALGO balance (SOL on Solana) and publishes the spendable
// part on /metrics (zs_signing_balance_algos or zs_signing_balance_sol, plus
// the last-success timestamp). The signing
// address pays the fee on every txn the node submits — settlement, ACME
// DNS-01, ip_sync — so an operator alerts on that gauge, or on the logs this
// poller emits, to refill before it
// drains. Advisory only: a low or unreadable balance never gates serving (the
// boot-time verifySigningBalance check is the hard floor; this is the ongoing
// visibility on top of it).
type SigningBalanceConfig struct {
	// PollInterval is how often to read the balance from the chain. Default 5m.
	// <= 0 disables the poller entirely (no gauge published).
	PollInterval time.Duration `yaml:"poll_interval"`
	// Timeout bounds a single balance read. Default 10s.
	Timeout time.Duration `yaml:"timeout"`
	// WarnBelowAlgos emits a one-shot WARN log (de-duped until the balance
	// recovers) when the SPENDABLE balance (total − Algorand min-balance) drops
	// below this many ALGO. Default 10, deliberately above the 5 ALGO spendable
	// floor under which proxies and clients stop sending inference requests
	// here, so the WARN arrives while there is still time to refill; set 0 to
	// disable the log while keeping the gauges. Algorand only.
	WarnBelowAlgos float64 `yaml:"warn_below_algos"`
	// WarnBelowSOL is WarnBelowAlgos on the Solana rail, compared with the
	// lamports above the signing key's rent reserve. Default 0.05, about 2,500
	// paid requests' fees: the routing floor there covers a single open, so
	// it is no refill window of its own.
	WarnBelowSOL float64 `yaml:"warn_below_sol"`
}

// WarnBelowMicroAlgos is WarnBelowAlgos as the monitor compares it: truncated
// to whole microAlgos, 0 when the WARN is off. The startup routing-floor check
// and the daemon both read it, so the two cannot disagree at the boundary.
func (sb SigningBalanceConfig) WarnBelowMicroAlgos() uint64 {
	if sb.WarnBelowAlgos <= 0 {
		return 0
	}
	return uint64(sb.WarnBelowAlgos * 1_000_000)
}

// WarnBelowLamports is WarnBelowSOL in whole lamports, 0 when the WARN is
// off, as WarnBelowMicroAlgos is.
func (sb SigningBalanceConfig) WarnBelowLamports() uint64 {
	if sb.WarnBelowSOL <= 0 {
		return 0
	}
	return uint64(sb.WarnBelowSOL * 1_000_000_000)
}

// Default warn thresholds, which a node on the other rail can't tell from
// unset.
const (
	defaultWarnBelowAlgos = 10
	defaultWarnBelowSOL   = 0.05
)

// ModelContextConfig is the node's per-model sizing ceiling enforced at
// reserve time. Both sizing fields are optional; a zero value means "no
// cap on this dimension".
//
// InputModalities and OutputModalities declare what content types the
// model accepts and produces. Use the canonical values: "text", "image",
// "audio", "video". Omitting both fields implies text-only I/O. The node
// advertises them on /v1/zs/details and the proxy surfaces them in
// /v1/models and /v1/zs/details so clients can filter models by
// capability without trial-and-error.
//
// InputModalities is also functional for chat models that offer the hayai
// image tools (image_tools): the Responses tool loop feeds a produced image
// back to the model (as an input_image item) only when the resolved input
// modalities include "image". A text-only chat model — including one reached
// via translate_responses_to_chat, like z.ai's glm-4.x-flash — gets only the
// tool's text status, never an input_image it would reject with a 400. The
// resolved value is discovery (runtimes that publish modalities — LM Studio /
// llama.cpp) overlaid with this declaration (config wins); a passthrough
// upstream that publishes nothing relies entirely on this field, so declare
// ["text","image"] on a vision-capable chat model to let it see produced
// images. The produced image always reaches the CLIENT either way, via the
// zs_image_*_call marker item.
//
// The proxy carries the same two sizing fields under the name
// ModelCapacityConfig (in proxy/internal/config), reached via
// operators[].model_capacities rather than a top-level map. The values
// should agree for a given (node, model) pair; the node is
// defense-in-depth, the proxy is the primary gatekeeper. The two types
// are intentionally not shared (different YAML surfaces, different
// packages). The payer filters with selection.FitsContextWindowFor, which
// offers a 9.11 node up to CeilingForwardFactor x its input ceiling, the
// rule checkInitialInputBudget forwards on — update both if it changes.
type ModelContextConfig struct {
	ContextWindow    uint64   `yaml:"context_window"`
	MaxOutputTokens  uint64   `yaml:"max_output_tokens"`
	InputModalities  []string `yaml:"input_modalities"`  // e.g. ["text","image","audio","video"]
	OutputModalities []string `yaml:"output_modalities"` // e.g. ["text"]
	// Reasoning / ToolUse / Tags advertise model capabilities and labels on
	// /v1/zs/details. Reasoning and ToolUse OVERRIDE upstream discovery when
	// set (config wins, discovery fills gaps) — declare them for runners that
	// don't publish capabilities (vLLM, llama.cpp, openai_passthrough,
	// Ollama-via-passthrough); LM Studio auto-discovers both. Tags are MERGED
	// (union, not override) with the model's HuggingFace cardData.tags, which the
	// node auto-discovers from the model's `source` repo (coordinates.discover_
	// huggingface) — so these config tags are additive, for labels HF doesn't
	// carry (e.g. "nsfw","uncensored"). "nsfw" is the canonical content-gating
	// value. These config tags (NOT the HF-discovered ones) feed the policy hash.
	Reasoning *ModelReasoningConfig `yaml:"reasoning,omitempty"`
	ToolUse   *bool                 `yaml:"tool_use,omitempty"`
	Tags      []string              `yaml:"tags,omitempty"`
	// MaxInputImages caps how many input-image content parts a single prompt may
	// carry to this model. Vision upstreams limit images per prompt (vLLM's
	// limit_mm_per_prompt → "At most N image(s) may be provided in one
	// prompt."). A request can exceed that two ways: the Responses tool loop
	// feeds an image tool's output back alongside the user's uploads, and on
	// either endpoint the caller can simply send — or replay across turns — more
	// images than the cap. When set, the node trims the OLDEST input images so
	// the count fits; the most recent image (a freshly produced tool image, or
	// the latest upload) is always kept. 0 (the default) means "no cap":
	// behavior only tightens once an operator declares the model's real limit.
	// Applies to both /v1/chat/completions and /v1/responses (Chat still never
	// feeds tool images back, so its count only grows from the caller's own
	// images). A zero-config backstop also learns N from an "At most N image(s)…"
	// 400 and retries once even when this is unset.
	MaxInputImages uint64 `yaml:"max_input_images,omitempty"`
}

// ModelReasoningConfig is the operator-declared reasoning capability for a
// model, mirroring inject.ModelReasoning. Set Supported: true (and optionally
// the effort taxonomy) to advertise a reasoning model on a runner that doesn't
// publish capabilities natively. AllowedEfforts is an open list (e.g.
// ["off","low","medium","high"]); DefaultEffort, when set, should be one of
// them.
type ModelReasoningConfig struct {
	Supported      bool     `yaml:"supported"`
	AllowedEfforts []string `yaml:"allowed_efforts,omitempty"`
	DefaultEffort  string   `yaml:"default_effort,omitempty"`
}

// CoordinatesDiscoveryConfig holds node-wide model-taxonomy discovery
// toggles (advisory; never gates routing/settlement).
type CoordinatesDiscoveryConfig struct {
	// DiscoverHuggingFace enables the deep-path HuggingFace Hub lookup that
	// enriches ?expand=coordinates with observed taxonomy (params / family /
	// quantization / variant). Default ON (opt-out): a declared model `source`
	// exists so consumers can get assured details from HF, so the lookup is on
	// out of the box; defaults() seeds it true and an explicit
	// `discover_huggingface: false` opts out (e.g. for a node that must make no
	// outbound calls to huggingface.co — the lookup reveals to HF which models
	// this node serves, though that set is already public on /v1/zs/details).
	// A raw HayaiConfig{} (tests / non-Load callers) leaves it false → no HF
	// egress unless explicitly built. The lookup is lazy (only on a per-model
	// deep drill-in), cached per repo for the process lifetime, timeout-bounded,
	// and fail-open. See internal/hfhub for the lookup itself.
	DiscoverHuggingFace bool `yaml:"discover_huggingface,omitempty"`
}

// ProvenanceConfig holds the node-wide model-identity gate state. The gate
// requires every advertised model to carry a checkable identity — a well-formed
// source pointer or a frontier-whitelist match (internal/provenance) —
// so the same underlying model resolves to one canonical name across operators
// instead of fragmenting under free-typed wire ids. Image-route models (an
// Image block) are exempt — a ComfyUI workflow maps to no single HF repo and
// isn't a frontier text LLM. See internal/provenance for the gate itself and
// SPEC §3c (models[].source).
//
// The gate is NOT operator-configurable: it was a toggle (`provenance.require`)
// until 2026-06-30, when the escape hatch was removed — a node that lets its
// operator advertise unverifiable models defeats the gate's purpose (one
// canonical name per model, network-wide), and the only operators it actually
// served were ones quietly opting out their own catalog. Require keeps its YAML
// field name reserved (tagged `yaml:"-"`) purely so a stale `provenance:
// {require: false}` left over in an old config is silently ignored rather than
// erroring; it can never be set from YAML or env.
type ProvenanceConfig struct {
	// Require exists only for internal/test fixtures that build a config
	// without going through Load (see RequireProvenance) — it is not reachable
	// from operator YAML or env. Production configs always enforce the gate.
	Require *bool `yaml:"-"`
}

// RequireProvenance reports whether the hard identity gate is on. Every config
// built via Load() enforces it unconditionally (defaults() seeds Require=true
// and the field can no longer be overridden from YAML or env — see
// ProvenanceConfig). nil ⇒ off only for a raw HayaiConfig{} built without Load
// (tests / internal callers), so existing test fixtures that predate the gate
// don't need to declare a source for every throwaway model id. The gate
// decides WHETHER a model is offered (advertised and reservable); it never
// rewrites the wire `model` string to the canonical name — a model that passes
// is served under the id the operator configured.
func (p ProvenanceConfig) RequireProvenance() bool { return p.Require != nil && *p.Require }

// CoordinatesConfig is the operator-declared model taxonomy for a model,
// mirroring inject.ModelCoordinates. Advisory only — it never gates
// routing/selection/settlement; it's for client-side grouping, display, and
// search. All fields optional; an empty block is a no-op. Config wins over
// runner-discovered (LM Studio architecture/quantization/params) and
// HF-Hub-discovered coordinates, mirroring Reasoning/ToolUse precedence.
type CoordinatesConfig struct {
	// Family is the canonical lineage/grouping key (e.g. "google/gemma-4-26b").
	Family string `yaml:"family,omitempty"`
	// Parameters is the total parameter count (e.g. 26000000000).
	Parameters uint64 `yaml:"parameters,omitempty"`
	// ActiveParameters is the per-token active count for MoE models (the "a4b"
	// in gemma-4-26b-a4b). Equal to Parameters / omitted for dense models.
	ActiveParameters uint64 `yaml:"active_parameters,omitempty"`
	// Quantization is the weight format ("Q4_K_M", "bf16", "fp8", ...).
	Quantization string `yaml:"quantization,omitempty"`
	// Variant is the finetune/lineage label ("instruct", "uncensored", ...) —
	// distinct from Tags (content classification).
	Variant string `yaml:"variant,omitempty"`
}

// WeightsConfig is the operator-declared weights-integrity block for a model,
// feeding the advisory weights_digest on /v1/zs/details. Advisory only — it
// never gates routing/selection/admission/settlement; it powers cross-operator
// weights-mismatch detection and out-of-band reference cross-checking. All
// fields optional. See SPEC §3c (?expand=digest).
type WeightsConfig struct {
	// Root is the model directory; Files are resolved against it. Empty Root
	// resolves Files against the node's working directory (or use absolute
	// paths).
	Root string `yaml:"root,omitempty"`
	// Files is the on-disk weight file set the node hashes into weights_digest:
	// one GGUF (the digest IS that file's sha256, == `sha256sum`), or the
	// safetensors shard set + config/tokenizer (the files' content digests,
	// sorted and folded — names and sizes are NOT part of it, so renaming a
	// declared file does not move the digest). Empty
	// ⇒ rely on the provider's own local path (provider: local) or mark
	// unverifiable.
	//
	// Note there is deliberately NO separate public-reference field here: the
	// artifact pointer the digest cross-checks against is ModelConfig.Source
	// (the mandatory identity key that already rides the bare /v1/zs/details
	// list), so a per-model weights ref would duplicate it. See SPEC §3c and
	// the OperatorDetailsModel.WeightsUnverifiableReason godoc.
	Files []string `yaml:"files,omitempty"`
	// Digest is a precomputed "sha256:<hex>" pin advertised verbatim with no
	// local I/O — the CVM-baked / tier-3 binding seam for a future TEE /
	// measurement-transparency build pipeline.
	// When set it wins over hashing Files. Validated as sha256: + 64 hex.
	Digest string `yaml:"digest,omitempty"`
}

// ImageBackend values. Empty means "no image backend".
const (
	ImageBackendComfyUI      = "comfyui"
	ImageBackendComfyUICloud = "comfyui_cloud"
	// ImageBackendOpenAIPassthrough forwards /v1/images/{generations,edits}
	// to an upstream OpenAI-compatible image API (e.g. xAI's
	// grok-imagine-image-quality). Unlike the ComfyUI backends it has no
	// workflow templates or sampler defaults — a generic OpenAI upstream gets
	// the request as-is, while a detected xAI base_url gets xAI-specific
	// reshaping (JSON edits, aspect_ratio/resolution generation params).
	ImageBackendOpenAIPassthrough = "openai_passthrough"
)

// ImageConfig is the per-model image-generation spec, declared under
// zs.models[<id>].image. When set, the model is routed to the
// configured ImageLLM provider via /v1/images/generations rather than
// the chat/responses paths. See SPEC.md "Dedicated image route"
// for the microUSDC billing model this slots into.
//
// Rate / EditRate are the billing basis: USD for one 1024x1024-standard image
// on the generation / edit route. The node bills
// imageprice.CostMicroUSDC(rate_microUSDC, n, size, quality) — exact,
// size-aware, no synthetic tokens — and tags the receipt OutputUsageType
// = Images. microUSDC = ceil(rate_usd × 1e6).
type ImageConfig struct {
	Backend string `yaml:"backend"`
	// Rate / EditRate: USD per 1024²-standard image (gen / edit). *float64
	// keeps the nil-vs-zero discipline (nil = "route not served"; an explicit
	// 0 = a deliberately free image route). image_rate is REQUIRED to serve the
	// gen / edit route (there is no synthetic basis).
	Rate     *float64 `yaml:"image_rate,omitempty"`
	EditRate *float64 `yaml:"image_edit_rate,omitempty"`
	MaxN     int      `yaml:"max_n,omitempty"`
	// DefaultSize / DefaultQuality fill in the size / quality when the caller
	// omits them, and DefaultSize is also the FLOOR (a smaller request is raised
	// to its area, a bare ratio is resolved at that area); MaxSize / MaxQuality
	// then cap the request — clamped DOWN — so a caller can neither be charged
	// for a larger image than the operator serves nor select a cheaper tier than
	// the operator renders. All optional; unset ⇒ no default, no floor and no
	// cap (unchanged behavior — the right choice for a ComfyUI backend that
	// renders arbitrary sizes). imagecommon.EffectiveSizeQuality is the single
	// resolver, shared with the in-chat tools (ImageToolConfig) and the reserve.
	// Primarily for the openai_passthrough route: xAI renders only its 1k/2k
	// tiers and defaults to 1k when told nothing, so set default_size + max_size
	// to "2048x2048" to make every request render and bill at the 2k tier.
	// Sizes accept "WxH" / "W:H" / "Nk" (imageprice.NormalizeSize); quality is
	// low/medium/standard/high (unknown ⇒ standard).
	//
	// The charge is ultimately measured off the delivered image, not these
	// values — see Server.measuredImageCharge.
	DefaultSize    string        `yaml:"default_size,omitempty"`
	MaxSize        string        `yaml:"max_size,omitempty"`
	DefaultQuality string        `yaml:"default_quality,omitempty"`
	MaxQuality     string        `yaml:"max_quality,omitempty"`
	Defaults       ImageDefaults `yaml:"defaults"`
	// EditDefaults overrides Defaults on the /v1/images/edits path —
	// useful when the gen and edit templates need different sampler
	// settings (e.g. Flux2 KSampler vs. FluxGuidance live on different
	// CFG scales). Any field left at its zero value falls back to the
	// matching field on Defaults. Optional; nil means "edits reuse
	// Defaults verbatim". Width/Height are commonly left zero here
	// since edit templates derive output size from the uploaded image.
	EditDefaults *ImageDefaults          `yaml:"edit_defaults,omitempty"`
	ComfyUI      *ImageComfyUIBlock      `yaml:"comfyui,omitempty"`
	ComfyUICloud *ImageComfyUICloudBlock `yaml:"comfyui_cloud,omitempty"`
}

// ImageDefaults holds the per-render parameters the OpenAI image API
// doesn't expose. The image provider's template renders these in for
// the workflow's KSampler / EmptyLatentImage / CheckpointLoader nodes.
// Checkpoint is the model filename in ComfyUI's models/checkpoints/
// directory; operators who hardcode the filename in their workflow JSON
// may leave it empty.
type ImageDefaults struct {
	Width      int     `yaml:"width"`
	Height     int     `yaml:"height"`
	Steps      int     `yaml:"steps"`
	CFG        float64 `yaml:"cfg"`
	Checkpoint string  `yaml:"checkpoint,omitempty"`
}

// UsesRate reports whether the generation route is served (image_rate set —
// the only basis; nil means the route is not served). UsesEditRate is the
// edit-route sibling.
func (c ImageConfig) UsesRate() bool     { return c.Rate != nil }
func (c ImageConfig) UsesEditRate() bool { return c.EditRate != nil }

// HasSizeCaps reports whether any size/quality default or cap knob is set. When
// false the dedicated image route leaves the request untouched (byte-for-byte),
// so a model configuring none of them behaves exactly as before this feature.
func (c ImageConfig) HasSizeCaps() bool {
	return c.DefaultSize != "" || c.MaxSize != "" || c.DefaultQuality != "" || c.MaxQuality != ""
}

// RateMicroUSDC returns the generation image rate in microUSDC for one
// 1024²-standard image (ceil(usd × 1e6)); 0 when Rate is unset or a
// deliberately-free (0) route. EditRateMicroUSDC is the edit sibling.
func (c ImageConfig) RateMicroUSDC() uint64     { return usdToMicroUSDC(c.Rate) }
func (c ImageConfig) EditRateMicroUSDC() uint64 { return usdToMicroUSDC(c.EditRate) }

// DefaultCostMicroUSDC is what a caller who sends NO size/quality is charged on
// the dedicated route: the per-1024²-standard rate resolved through
// default_size/default_quality and clamped to max_size/max_quality — the same
// resolution the reserve and the billing path apply. Advertised as
// image_default_micro_usdc so a client's headline is the price actually paid
// rather than the per-1024² unit an operator pinned to the 2k tier divides by 4.
//
// Returns 0 when the model configures no default/cap knobs: the *Rate* base
// already IS the representative price there, and the field drops via omitempty.
// EditDefaultCostMicroUSDC is the edit sibling (image_edit_rate basis).
func (c ImageConfig) DefaultCostMicroUSDC() uint64 {
	return c.defaultCostFor(c.RateMicroUSDC())
}

func (c ImageConfig) EditDefaultCostMicroUSDC() uint64 {
	return c.defaultCostFor(c.EditRateMicroUSDC())
}

func (c ImageConfig) defaultCostFor(rate uint64) uint64 {
	if !c.HasSizeCaps() {
		return 0
	}
	size, quality := imagecommon.EffectiveSizeQuality(
		"", "", c.DefaultSize, c.MaxSize, c.DefaultQuality, c.MaxQuality)
	return imageprice.PerImageMicroUSDC(rate, size, quality)
}

// CapMicroUSDC is the worst-case per-image price on the dedicated route:
// rate × Factor(max_size, max_quality). Advertised as image_cap_micro_usdc so a
// client can show a default→cap range.
//
// Returns 0 when NO cap is configured — and that is not the same as the in-loop
// tool, whose ceiling falls back to the pinned 1024²/medium reference. An
// uncapped dedicated route has no ceiling at all (the CALLER picks the size, so
// the charge scales without bound), so there is no honest cap to quote and the
// field drops via omitempty. EditCapMicroUSDC is the edit sibling.
func (c ImageConfig) CapMicroUSDC() uint64     { return c.capFor(c.RateMicroUSDC()) }
func (c ImageConfig) EditCapMicroUSDC() uint64 { return c.capFor(c.EditRateMicroUSDC()) }

func (c ImageConfig) capFor(rate uint64) uint64 {
	if c.MaxSize == "" && c.MaxQuality == "" {
		return 0
	}
	return imageprice.PerImageMicroUSDC(rate, c.MaxSize, c.MaxQuality)
}

// usdToMicroUSDC converts a USD-per-image rate to microUSDC (ceil). nil or
// a non-positive value yields 0 (a free image route).
func usdToMicroUSDC(usd *float64) uint64 {
	if usd == nil || *usd <= 0 {
		return 0
	}
	return uint64(math.Ceil(*usd * 1_000_000))
}

// ImageComfyUIBlock is the per-model ComfyUI binding: which workflow
// template renders this model's requests. The template is an API-format
// ComfyUI workflow with Go text/template placeholders for
// .Prompt / .Width / .Height / .BatchSize / .Seed / .Steps / .CFG /
// .NegPrompt / .Quality. See node/docs/operator-guide.md (image generation).
//
// Exactly one of TemplatePath (filesystem) or TemplateInternal (a name
// of a workflow embedded in internal/llm/comfyui/builtin/) must be set
// for the (text → image) generation workflow.
//
// EditTemplatePath / EditTemplateInternal are optional and select the
// (image -> image) edit workflow for /v1/images/edits. At most one of
// the two may be set. When either is set, ImageConfig.image_edit_rate
// must be configured.
type ImageComfyUIBlock struct {
	TemplatePath         string `yaml:"template_path,omitempty"`
	TemplateInternal     string `yaml:"template_internal,omitempty"`
	EditTemplatePath     string `yaml:"edit_template_path,omitempty"`
	EditTemplateInternal string `yaml:"edit_template_internal,omitempty"`
}

// ImageComfyUICloudBlock is the per-model binding for Comfy Org's
// hosted Cloud (cloud.comfy.org). Same workflow-template shape as
// ImageComfyUIBlock — kept as a distinct type because the active
// image_llm.provider gates which sub-block is required.
//
// Same edit-template semantics as ImageComfyUIBlock.
type ImageComfyUICloudBlock struct {
	TemplatePath         string `yaml:"template_path,omitempty"`
	TemplateInternal     string `yaml:"template_internal,omitempty"`
	EditTemplatePath     string `yaml:"edit_template_path,omitempty"`
	EditTemplateInternal string `yaml:"edit_template_internal,omitempty"`
}

// ImageLLMConfig selects and configures the image-generation provider.
// Sibling of LLMConfig — the image and text providers are independent
// and can be configured to different backends. Empty Provider means
// "no image backend": the node won't serve /v1/images/generations and
// any per-model `image:` block is rejected at startup.
type ImageLLMConfig struct {
	Provider     string             `yaml:"provider"` // "" | "comfyui" | "comfyui_cloud" | "openai_passthrough"
	ComfyUI      ComfyUIConfig      `yaml:"comfyui"`
	ComfyUICloud ComfyUICloudConfig `yaml:"comfyui_cloud"`
	OpenAI       OpenAIImageConfig  `yaml:"openai"`

	// UpstreamZDRDeclared is the image twin of LLMConfig.UpstreamZDRDeclared,
	// separate because the two routes can point at different upstreams and an
	// operator's arrangement with one says nothing about the other.
	UpstreamZDRDeclared bool `yaml:"upstream_zdr_declared,omitempty"`

	// AllowUpstreamRetention is the image twin of
	// LLMConfig.AllowUpstreamRetention, separate for the same reason as the
	// declaration above: the routes point at independent upstreams, so opting
	// one out says nothing about the other. Read its godoc for what the knob
	// costs — including that an opted-out image route also stops refusing
	// multipart /images/edits, which the pin refuses only because form-data
	// cannot carry `provider`.
	AllowUpstreamRetention bool `yaml:"allow_upstream_retention,omitempty"`
}

// OpenAIImageConfig points the node at an upstream OpenAI-compatible image
// API (the openai_passthrough image backend) — e.g. xAI at
// https://api.x.ai/v1. BaseURL is the API root (the operator includes the
// version segment, typically /v1); the node appends /images/generations and
// /images/edits. APIKey may be set in the file OR (preferred) via
// NODE_IMAGE_LLM_OPENAI_API_KEY, which overrides it — exactly like the text
// llm.openai.api_key block it mirrors. It is independent of the text block, so
// an operator can point text and image at different upstreams (or the same one
// with separate keys).
type OpenAIImageConfig struct {
	BaseURL string `yaml:"base_url"`
	APIKey  string `yaml:"api_key"`
}

// RequiresZeroDataRetention reports whether this image upstream must confirm
// zero data retention (x-zero-data-retention: true) before the node serves it.
// Mirrors OpenAIConfig.RequiresZeroDataRetention exactly: required
// unconditionally and non-configurably whenever base_url resolves to xAI
// (inject.InferDialect == DialectXAI). store:false is NOT ZDR on xAI, so there
// is deliberately no knob to disable this. Every other upstream returns false.
func (c OpenAIImageConfig) RequiresZeroDataRetention() bool {
	return inject.InferDialect(c.BaseURL) == inject.DialectXAI
}

// RefusesWatermarkedOutput is the image twin of
// OpenAIConfig.RefusesWatermarkedOutput.
func (c OpenAIImageConfig) RefusesWatermarkedOutput() bool {
	return inject.InferDialect(c.BaseURL) == inject.DialectXAI
}

// EnforcesUpstreamPrivacy is the image twin of
// OpenAIConfig.EnforcesUpstreamPrivacy — OpenRouter serves image models too,
// and the image provider carries its own base_url, so a node can legitimately
// enforce on one route and not the other.
//
// Same split as the text one: this answers "is there a pin here" off the URL
// alone. Whether it is in force is ImageLLMConfig.EnforcesUpstreamPrivacy,
// which honours `image_llm.allow_upstream_retention`.
func (c OpenAIImageConfig) EnforcesUpstreamPrivacy() bool {
	return inject.InferDialect(c.BaseURL) == inject.DialectOpenRouter
}

// ComfyUIConfig points the node at a long-lived ComfyUI server,
// usually loopback. Like the text-LLM client, this carries no
// request-level Timeout — image generation can run for minutes, and
// per-request deadlines are supplied via context instead.
type ComfyUIConfig struct {
	BaseURL string `yaml:"base_url"`
	// DataDir is the ComfyUI base directory (the one containing input/,
	// output/, temp/) on a filesystem the node can write to — set it when
	// the node is co-located with (or shares a volume with) the ComfyUI
	// process so the node can delete the images it generates. Empty
	// disables node-side cleanup: vanilla ComfyUI exposes no API to delete
	// input/output files, so without a shared path the operator must clean
	// them via their own cron. Cloud has no equivalent (it uses asset
	// DELETE), so this field lives only on the self-hosted block. Override
	// with NODE_IMAGE_LLM_COMFYUI_DATA_DIR. See
	// node/docs/operator-guide.md "Disk cleanup".
	DataDir string `yaml:"data_dir"`
}

// ComfyUICloudConfig points the node at Comfy Org's hosted Cloud
// (cloud.comfy.org). The API surface mirrors self-hosted ComfyUI —
// same /prompt + /history + /view paths under an /api prefix, same
// WebSocket event protocol — but adds an X-API-Key header.
//
// APIKey is sourced from NODE_LLM_COMFYUI_CLOUD_API_KEY and never
// stored in YAML (yaml:"-"). Subscription-tier concurrent-job caps
// (Creator 3, Pro 5) are enforced by setting the per-model
// zs.models[<id>].max_active_tickets to match — the ticket
// store admits at most that many in-flight requests per model.
type ComfyUICloudConfig struct {
	BaseURL string `yaml:"base_url"`
	APIKey  string `yaml:"-"`
}

// LLMConfig selects and configures the upstream LLM provider.
// "openai_passthrough" forwards to an OpenAI-compatible HTTP endpoint
// (real OpenAI, vLLM, hosted OpenAI-compatible APIs). "lmstudio",
// "llamacpp" and "kronk" point at a locally-running LM Studio,
// llama-server or Kronk instance — they share the openai_passthrough
// chat/completion path but use runtime-specific metadata APIs (LM Studio's
// /api/v1/models, llama-server's /props, Kronk's /v1/kronk/*) so
// /v1/zs/details carries context windows and modalities without the operator
// hand-authoring every entry's `context` block under zs.models. Kronk
// additionally reports each model's provenance source, which neither shape of
// its GGUF-derived ids could otherwise satisfy — see SourceIsInferred. Unlike llama-server, Kronk
// serves many models from one process. /v1/models stays OpenAI-compatible —
// the rich metadata flows through DiscoveredModels into the details
// endpoint, which the proxy and TUI consume. "local" supervises a local llama.cpp
// `llama-server` child process and talks to it over loopback; see
// node/internal/llm/LOCAL_PROVIDER.md for the current local-provider limits
// (single model, no /v1/responses, no HuggingFace pull). "vertexai"
// targets Google Vertex AI's OpenAI-compatible surface (Gemini family,
// gpt-oss MaaS) using Application Default Credentials — intended for
// nodes running inside GCP (Cloud Run, GKE, GCE).
type LLMConfig struct {
	Provider    string            `yaml:"provider"`
	OpenAI      OpenAIConfig      `yaml:"openai"`
	Local       LocalLLMConfig    `yaml:"local"`
	VertexAI    VertexAIConfig    `yaml:"vertexai"`
	HealthCheck HealthCheckConfig `yaml:"health_check"`

	// UpstreamZDRDeclared lets an operator ASSERT a zero-retention arrangement
	// with this upstream that the node has no way to check — an OpenAI or Azure
	// ZDR agreement, a Vertex data-residency contract, a runtime on hardware
	// they own. It advertises inject.RetentionOperatorDeclared, the weakest rung
	// of the retention ladder and the only one an operator can put a node on
	// themselves.
	//
	// It lives on LLMConfig rather than under `openai:` so it reaches every
	// provider. The operators who most need it are exactly the ones the node
	// cannot derive a tier for, and half of them are not on an OpenAI-compatible
	// base_url at all.
	//
	// It is a BOOL, not the tier string, and deliberately so: a string field
	// would let an operator type "upstream_confirmed" and claim evidence the
	// node never gathered. Declaring is the only thing an operator can do, so
	// declaring is the only thing the knob can say. It never overrides a tier
	// the node derived — see the node's retention resolver.
	UpstreamZDRDeclared bool `yaml:"upstream_zdr_declared,omitempty"`

	// AllowUpstreamRetention releases the OpenRouter privacy pin on this route:
	// the node stops force-setting `provider.zdr: true` and
	// `provider.data_collection: "deny"` on every outbound body. It exists
	// because the pin makes a model with no zero-retention endpoint UNROUTABLE
	// and turns that into a boot failure, which leaves an operator no way to
	// serve such a model even knowingly. `:free` variants are the usual case.
	//
	// It costs more than its name says, and all four consequences belong
	// wherever this is surfaced: the ZDR constraint is gone; `data_collection`
	// is gone too, so OpenRouter's Data Training block — which ships with "allow
	// free endpoints that train on request data" ON — governs again; the node
	// advertises no `upstream_enforced` tier; and both keys become
	// caller-writable, since the proxy's DropRoutingPreferences is proxy-side
	// and a client speaking straight to a node does not strip them.
	//
	// It does NOT touch the xAI gate. That one CHECKS a response header the
	// upstream emits, costs nothing to keep, and stays unconditional — see
	// OpenAIConfig.RequiresZeroDataRetention.
	//
	// Named for what it PERMITS rather than what it disables, so the Go zero
	// value enforces. A field spelled `enforce_upstream_privacy` would need a
	// *bool to tell "omitted" from "false", and would get the default wrong the
	// one time a caller forgot to wire it. The same asymmetry protects
	// `init --from`, which does not round-trip this key: dropping an opt-out
	// restores enforcement.
	//
	// No env-var override, matching UpstreamZDRDeclared. A privacy weakener
	// should be visible in the config file under review rather than injectable
	// from the environment.
	AllowUpstreamRetention bool `yaml:"allow_upstream_retention,omitempty"`
}

// HealthCheckConfig drives the background probe that keeps the node's
// advertised model set honest. Every Interval the node asks the
// provider for the models the upstream currently serves (for
// openai_passthrough / lmstudio / llamacpp / kronk this is a GET /v1/models
// against the real backend); FailureThreshold consecutive probe
// failures flips the backend to "unavailable", at which point
// /v1/zs/details advertises zero models and /v1/zs/reserve
// returns 503 until a probe succeeds again. Always on — there is no
// enable flag; the knobs only tune cadence and tolerance. Timeout
// bounds a single probe (the provider's own HTTP client runs with no
// timeout so long SSE streams aren't cut, so the probe needs its own
// deadline).
type HealthCheckConfig struct {
	Interval         time.Duration `yaml:"interval"`          // default 30s
	Timeout          time.Duration `yaml:"timeout"`           // default 5s
	FailureThreshold int           `yaml:"failure_threshold"` // default 2
}

type OpenAIConfig struct {
	// BaseURL is the OpenAI-compatible API root; bare endpoint paths are appended. Include the version segment (typically /v1) yourself. See docs/operator-guide.md for examples (including non-/v1-rooted providers).
	BaseURL string        `yaml:"base_url"`
	APIKey  string        `yaml:"api_key"`
	Timeout time.Duration `yaml:"timeout"`
	// TranslateResponsesToChat emulates /v1/responses on top of
	// /v1/chat/completions for upstreams that don't implement the
	// Responses API surface (older LM Studio, llama.cpp's own server,
	// some vLLM builds). Tri-state pointer so provider=llamacpp can
	// default it to true at validation time while provider=lmstudio,
	// provider=kronk and provider=openai_passthrough leave it false
	// (recent LM Studio and Kronk implement /v1/responses natively, and
	// pointing at real OpenAI always wants the native surface — translation
	// drops previous_response_id and reasoning, which clients then silently
	// lose). Set explicitly in YAML or via
	// NODE_LLM_OPENAI_TRANSLATE_RESPONSES_TO_CHAT to lock either
	// polarity.
	TranslateResponsesToChat *bool `yaml:"translate_responses_to_chat"`
	// DebugDumpErrors is a DEV-ONLY escape hatch (default false): when true,
	// the OpenAI-compatible provider writes a human-readable dump of the
	// request the node sent AND the upstream's error response to STDERR on
	// every non-2xx upstream response. It deliberately writes decrypted
	// prompt/response content — bypassing the node's prompt/response
	// non-retention invariant — so it is for local debugging only. Config
	// validation REJECTS it under tee.mode != none (it would leak the very
	// prompts the TEE seals) and emits a loud startup WARN whenever it's on.
	// Settable via NODE_LLM_OPENAI_DEBUG_DUMP_ERRORS.
	DebugDumpErrors bool `yaml:"debug_dump_errors"`
	// LogRawUsage (default false) makes the OpenAI-compatible provider log each
	// upstream `usage` object verbatim at INFO ("raw upstream usage"). It is a
	// diagnostic for confirming which cached-token (or other) fields a provider
	// actually reports — e.g. whether z.ai/GLM surfaces a cache field the node
	// doesn't yet extract. Unlike debug_dump_errors this is privacy-safe: the
	// usage object is counts-only (no prompt/response content), so it is NOT
	// gated by tee.mode. Off by default to avoid log noise; turn on for a
	// capture run. Settable via NODE_LLM_OPENAI_LOG_RAW_USAGE.
	LogRawUsage bool `yaml:"log_raw_usage"`
	// Bounded in-place retry of transient upstream failures (429/502/503/504
	// and pre-response transport errors), applied only before any stream
	// frame is emitted. MaxRetries is the number of additional attempts after
	// the first; 0 disables retries. Backoff is exponential with full jitter
	// from RetryBaseDelay, capped per-attempt at RetryMaxDelay (which also
	// clamps an upstream Retry-After hint), and the cumulative backoff across
	// all retries is bounded by RetryTotalCap so a busy upstream can't stall a
	// request indefinitely. Shared by provider=openai_passthrough / lmstudio /
	// llamacpp / kronk (they wrap the same client).
	MaxRetries     int           `yaml:"max_retries"`
	RetryBaseDelay time.Duration `yaml:"retry_base_delay"`
	RetryMaxDelay  time.Duration `yaml:"retry_max_delay"`
	RetryTotalCap  time.Duration `yaml:"retry_total_cap"`
}

// RequiresZeroDataRetention reports whether this upstream must confirm zero data
// retention (via the x-zero-data-retention: true response header) before the
// node will serve it. It is required, unconditionally and non-configurably,
// whenever base_url resolves to xAI (inject.InferDialect == DialectXAI): xAI
// retains API traffic for 30 days by default, and store:false
// (inject.DefaultStoreFalse) does NOT disable that — only org-level ZDR does —
// so there is deliberately no knob to turn this off. Every other provider
// returns false (they don't emit the header). Used at the buildProvider /
// HealthMonitor seam.
func (c OpenAIConfig) RequiresZeroDataRetention() bool {
	return inject.InferDialect(c.BaseURL) == inject.DialectXAI
}

// RefusesWatermarkedOutput reports whether the node refuses any response this
// upstream marks as watermarked (x-watermark: true). It holds,
// unconditionally and non-configurably, whenever base_url resolves to xAI:
// xAI watermarks text output from its newer models by default and offers no
// request flag to turn it off, only a per-model team setting in its console.
// It is a separate predicate from RequiresZeroDataRetention even though both
// key on the same dialect today, so that narrowing one cannot silently narrow
// the other.
func (c OpenAIConfig) RefusesWatermarkedOutput() bool {
	return inject.InferDialect(c.BaseURL) == inject.DialectXAI
}

// EnforcesUpstreamPrivacy reports whether this upstream HAS the pinned
// zero-data-retention / no-training constraints to carry
// (inject.EnforceUpstreamPrivacy) — true whenever base_url resolves to
// OpenRouter. It is a pure function of the URL and must stay one.
//
// It answers "is there a pin here", NOT "is the pin in force". The second
// question is LLMConfig.EnforcesUpstreamPrivacy, which additionally narrows to
// routes that use this block and honours the one operator opt-out,
// `llm.allow_upstream_retention`. Consumers ask the route-level predicate;
// nothing outside this file should call this one.
//
// Keeping the split here is what makes the opt-out safe to have. Everything the
// operator can say lives one level up, so this predicate cannot be talked out
// of recognising an OpenRouter URL — and the xAI sibling,
// RequiresZeroDataRetention, has no opt-out at any level.
//
// The two gates differ in MECHANISM because the two upstreams expose the
// guarantee in opposite directions. xAI confirms per response what its org
// already set, so the node CHECKS. OpenRouter lets the request decide, and its
// privacy settings are documented as tighten-only, so the node PINS — and the
// operator's dashboard, which no OpenRouter API exposes for reading anyway,
// stops being able to weaken the outcome. See inject.EnforceUpstreamPrivacy.
//
// Keyed off inject.InferDialect(base_url), NOT off the resolved tool-pricing
// dialect. That one is an operator override (tool_pricing.vendor.dialect,
// override-wins in ResolveToolPricing), so reading it here would make
// `dialect: generic` a SECOND, undocumented way to release the pin — reachable
// by an operator tuning tool prices who never intended to touch privacy at all.
// There is exactly one key that releases it, it is spelled
// `allow_upstream_retention`, and it is not this one.
func (c OpenAIConfig) EnforcesUpstreamPrivacy() bool {
	return inject.InferDialect(c.BaseURL) == inject.DialectOpenRouter
}

// UsesOpenAIBlock reports whether this route's requests actually go to
// `llm.openai.base_url`.
//
// `provider: local` supervises its own llama-server and `provider: vertexai`
// authenticates out-of-band; NEITHER constructs an OpenAIPassthrough, so their
// `llm.openai` block is inert — and `validateLocalLLM` neither reads nor clears
// `base_url`, so an operator migrating onto local weights legally leaves the old
// URL behind (a shape `TestRetentionForModel_TextLadder` certifies).
//
// Every consumer of the upstream predicates must go through the wrappers below
// rather than reaching into `.OpenAI` directly, because a dead URL there
// otherwise answers for a route it is not on: it made the boot gate refuse to
// start a node whose prompts never leave the box, and made the doctor print
// "every request pins provider.zdr" about requests that are never sent.
func (c LLMConfig) UsesOpenAIBlock() bool {
	switch c.Provider {
	case "", "local", "vertexai":
		return false
	}
	return true
}

// RequiresZeroDataRetention is OpenAIConfig's, narrowed to routes that use it.
func (c LLMConfig) RequiresZeroDataRetention() bool {
	return c.UsesOpenAIBlock() && c.OpenAI.RequiresZeroDataRetention()
}

// RefusesWatermarkedOutput is OpenAIConfig's, narrowed to routes that use it.
func (c LLMConfig) RefusesWatermarkedOutput() bool {
	return c.UsesOpenAIBlock() && c.OpenAI.RefusesWatermarkedOutput()
}

// EnforcesUpstreamPrivacy is OpenAIConfig's, narrowed to routes that use it and
// to operators who have not released the pin.
//
// This is the predicate every consumer must ask — the retention ladder, the
// policy fingerprint, the boot coverage gate and the doctor rows all read it,
// which is what keeps them from disagreeing about whether the constraint is in
// force. Gating the egress site alone would let a node pin nothing while still
// advertising `upstream_enforced`.
func (c LLMConfig) EnforcesUpstreamPrivacy() bool {
	return c.UsesOpenAIBlock() && !c.AllowUpstreamRetention && c.OpenAI.EnforcesUpstreamPrivacy()
}

// PermitsUpstreamRetention reports whether the opt-out is LIVE on this route:
// the upstream has a pin to release AND the operator released it. It is the
// exact complement of EnforcesUpstreamPrivacy over "this route uses the openai
// block and its base_url is OpenRouter", so the two are never both true and
// never both false there.
//
// It exists as its own predicate rather than as `!EnforcesUpstreamPrivacy()`
// because that negation is also true of every upstream with no pin in the first
// place — a local runtime is not "permitting retention", it has nothing to
// permit. Callers that warn, or that wire the provider, need the narrower
// question.
//
// The verb is deliberate: NOT AllowsUpstreamRetention, which differs from the
// field it reads by a single letter.
func (c LLMConfig) PermitsUpstreamRetention() bool {
	return c.UsesOpenAIBlock() && c.AllowUpstreamRetention && c.OpenAI.EnforcesUpstreamPrivacy()
}

// UsesOpenAIBlock is the image twin. Only `openai_passthrough` forwards to
// `image_llm.openai.base_url`; a `comfyui` image route talks to
// `image_llm.comfyui.base_url` and never constructs an OpenAIImageProvider, so
// a leftover openai URL there described an upstream not in the path — and made
// a node generating images entirely on loopback advertise an xAI
// zero-retention claim.
func (c ImageLLMConfig) UsesOpenAIBlock() bool {
	return c.Provider == ImageBackendOpenAIPassthrough
}

// RequiresZeroDataRetention is OpenAIImageConfig's, narrowed to routes that use it.
func (c ImageLLMConfig) RequiresZeroDataRetention() bool {
	return c.UsesOpenAIBlock() && c.OpenAI.RequiresZeroDataRetention()
}

// RefusesWatermarkedOutput is OpenAIImageConfig's, narrowed to routes that use it.
func (c ImageLLMConfig) RefusesWatermarkedOutput() bool {
	return c.UsesOpenAIBlock() && c.OpenAI.RefusesWatermarkedOutput()
}

// EnforcesUpstreamPrivacy is OpenAIImageConfig's, narrowed to routes that use it
// and to operators who have not released the pin. The image twin of
// LLMConfig.EnforcesUpstreamPrivacy — read that one for why every consumer must
// ask the route-level predicate rather than the URL-level one.
func (c ImageLLMConfig) EnforcesUpstreamPrivacy() bool {
	return c.UsesOpenAIBlock() && !c.AllowUpstreamRetention && c.OpenAI.EnforcesUpstreamPrivacy()
}

// PermitsUpstreamRetention is the image twin of
// LLMConfig.PermitsUpstreamRetention: the opt-out is LIVE on this route.
func (c ImageLLMConfig) PermitsUpstreamRetention() bool {
	return c.UsesOpenAIBlock() && c.AllowUpstreamRetention && c.OpenAI.EnforcesUpstreamPrivacy()
}

// RequiresReasoningItemNormalization reports whether replayed Responses
// `input[]` reasoning items must be repaired to the shape this upstream
// emitted before being forwarded — see inject.NormalizeReasoningItems.
//
// xAI binds its `encrypted_content` blob to the surrounding item and
// rejects the entire request ("Could not decode the compaction blob") when
// a client replays that item with a different shape, which is what Codex
// does. Gated on the dialect rather than applied unconditionally: for every
// other upstream this is a no-op at best, and a body rewrite nobody asked
// for at worst.
func (c OpenAIConfig) RequiresReasoningItemNormalization() bool {
	return inject.InferDialect(c.BaseURL) == inject.DialectXAI
}

// ResolveTranslateResponsesToChat is the canonical reader for the
// tri-state pointer: nil → false, explicit value → that value. Use this
// at the buildProvider seam so the field's pointer-ness doesn't leak
// into the dispatcher.
//
// It answers "what did the operator set", NOT "does this node translate" —
// see LLMConfig.TranslatesResponses, which is the one to ask when the
// behaviour is what matters.
func (c OpenAIConfig) ResolveTranslateResponsesToChat() bool {
	if c.TranslateResponsesToChat == nil {
		return false
	}
	return *c.TranslateResponsesToChat
}

// AlwaysTranslatesResponses reports whether this provider emulates
// /v1/responses no matter what llm.openai.translate_responses_to_chat says,
// because its upstream has no Responses surface at all: the supervised
// llama-server, and Vertex's OpenAI-compat layer (.../endpoints/openapi/,
// which exposes Chat Completions and /v1/models and nothing else).
//
// The knob is inert for these two, so anything that reports on it — doctor's
// A/B recommendation is the live case — has to say so rather than tell an
// operator to change a setting that does nothing.
func (c LLMConfig) AlwaysTranslatesResponses() bool {
	switch c.Provider {
	case "local", "vertexai":
		return true
	}
	return false
}

// TranslatesResponses reports whether the node will emulate /v1/responses on
// top of chat completions for this config — the operator's knob OR a provider
// that ignores it. buildProvider makes the wrapping decision with exactly this
// predicate, so nothing else has to re-derive it from the provider name.
//
// This is the config-side twin of llm.TranslatesResponses, which answers the
// same question from a constructed provider. Prefer that one wherever a
// provider is in hand; this exists for the CLI, which has only a config.
func (c LLMConfig) TranslatesResponses() bool {
	return c.AlwaysTranslatesResponses() || c.OpenAI.ResolveTranslateResponsesToChat()
}

// LocalLLMConfig configures the supervised llama.cpp `llama-server`
// child. It currently supports exactly one model (validate rejects more);
// a multi-instance router is a planned follow-up (see
// node/internal/llm/LOCAL_PROVIDER.md). Host/Port pin the loopback
// endpoint llama-server binds; Port=0 lets the OS pick.
//
// ParallelSlots maps to llama-server's `--parallel` and is the number
// of inference sessions the child can decode concurrently. Zero (the
// default) means "auto" — buildProvider derives it from
// Hayai.MaxActiveTickets so the local engine actually serves the
// concurrency the node admits. Setting it explicitly overrides the
// auto value.
type LocalLLMConfig struct {
	BinaryPath     string             `yaml:"binary_path"`
	StartupTimeout time.Duration      `yaml:"startup_timeout"`
	Host           string             `yaml:"host"`
	Port           int                `yaml:"port"`
	MaxLoaded      int                `yaml:"max_loaded"`
	ParallelSlots  int                `yaml:"parallel_slots"`
	VerboseLlama   bool               `yaml:"verbose_llama"`
	Models         []LocalModelConfig `yaml:"models"`
}

// ResolveParallelSlots returns the concrete llama-server slot count to
// pass into the supervisor. Zero on the config is the documented "auto"
// sentinel and resolves to maxActiveTickets so the local engine serves
// the concurrency the node admits. The result is always >= 1; a
// non-positive maxActiveTickets (which validation rejects, but defense
// in depth) clamps to 1 so the supervisor never spawns with --parallel
// 0.
func (c LocalLLMConfig) ResolveParallelSlots(maxActiveTickets int) int {
	n := c.ParallelSlots
	if n == 0 {
		n = maxActiveTickets
	}
	if n < 1 {
		n = 1
	}
	return n
}

// VertexAIConfig configures the Vertex AI provider. The node uses
// Application Default Credentials to fetch a short-lived OAuth access
// token (the standard scope is cloud-platform), so no api_key field is
// needed — operators run inside a GCP environment that vends ADC
// (Cloud Run service identity, GKE Workload Identity, GCE service
// account, or `gcloud auth application-default login` for local dev).
//
// /v1/responses is emulated on top of /v1/chat/completions via
// WrapWithResponsesTranslation in buildProvider; Vertex's compat layer
// (.../endpoints/openapi/) only exposes Chat Completions and /v1/models.
//
// Endpoint is an optional override used by tests and self-hosted
// mirrors; leave empty in production and the provider builds the
// canonical regional URL from Project + Location.
type VertexAIConfig struct {
	Project  string                    `yaml:"project"`
	Location string                    `yaml:"location"`
	Timeout  time.Duration             `yaml:"timeout"`
	Endpoint string                    `yaml:"endpoint"`
	Models   []VertexAIModelDescriptor `yaml:"models"`
}

// VertexAIModelDescriptor declares one model the Vertex AI provider
// surfaces via /v1/models. ID is the model id passed to Vertex on the
// wire — for Gemini and gpt-oss MaaS it is prefixed with the publisher
// (e.g. "google/gemini-2.5-flash", "openai/gpt-oss-120b"). The catalog
// is operator-declared rather than fetched from Vertex so the proxy's
// sizing filter and zs.models[].context ceiling stay authoritative.
type VertexAIModelDescriptor struct {
	ID            string `yaml:"id"`
	ContextWindow uint64 `yaml:"context_window"`
}

// LocalModelConfig declares one GGUF the local provider can serve.
// ID is the model id surfaced via /v1/models and matched against the
// `model` field on incoming requests. ModelPath is the GGUF file on
// disk (HuggingFace pull is deferred). GPULayers maps to -ngl (0 =
// CPU only). Threads maps to -t (0 = llama-server default). ExtraArgs
// are appended verbatim to the llama-server command line so operators
// can pass backend-specific flags without a config-surface change —
// note that --parallel, -np, and --cont-batching are derived from
// LocalLLMConfig.ParallelSlots and rejected here to avoid conflicts.
//
// ContextWindow is the **per-session** token budget. The supervisor
// passes `-c (ContextWindow * ParallelSlots)` to llama-server, which
// divides its KV cache evenly across slots — so each concurrent
// session ends up with the value declared here. This matches what
// Hayai.ModelContextWindows already enforces at the reserve layer.
type LocalModelConfig struct {
	ID            string   `yaml:"id"`
	ModelPath     string   `yaml:"model_path"`
	ContextWindow uint64   `yaml:"context_window"`
	GPULayers     int      `yaml:"gpu_layers"`
	Threads       int      `yaml:"threads"`
	ExtraArgs     []string `yaml:"extra_args"`
}

func defaults() *Config {
	return &Config{
		Server: ServerConfig{
			// Loopback default — safe: an unconfigured binary serves nobody
			// until deliberately exposed. A serving node binds all interfaces
			// (":9090" — dual-stack IPv4+IPv6) and serves HTTPS via tls.mode:
			// acme, or a single reverse proxy; `zs-node init` writes that
			// public bind for you. The private (ops) listener stays loopback.
			Listen:               "127.0.0.1:9090",
			PrivateListen:        "127.0.0.1:9091",
			ReadTimeout:          30 * time.Second,
			WriteTimeout:         0,
			IdleTimeout:          120 * time.Second,
			SSEKeepAliveInterval: 15 * time.Second,
			// Drain defaults. 20s of ticket grace comfortably covers a request
			// already in flight when SIGTERM lands. 5m of inference drain is sized
			// so a long streaming response finishes rather than being truncated —
			// the payer has already paid for it — while still bounding a deploy.
			// 30s for the final connection close, replacing a hardcoded 10s.
			DrainGrace:      20 * time.Second,
			DrainTimeout:    5 * time.Minute,
			ShutdownTimeout: 30 * time.Second,
			TLS: TLSConfig{
				Mode: TLSModeOff,
			},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "text",
		},
		Zs: HayaiConfig{
			MaxActiveTickets: 16,
			// Per-payer concurrent-slot cap: with a 16-slot model pool, 4
			// bounds one authenticated payer to a quarter of it, so saturating a
			// model takes several concurrently-opted-in payers instead of one.
			// Generous enough for legitimate parallelism; an explicit
			// payer_slot_cap: 0 (global or per-model) disables it.
			PayerSlotCap:        4,
			TicketTTL:           5 * time.Second,
			DefaultExpiresAfter: 5 * time.Minute,
			Models:              map[string]ModelConfig{},
			// Reserve admission hardening is ON out of the box (the node,
			// proxy, and client ship signing together). Both are internal
			// escape hatches — an explicit `require_payer_sig: false` /
			// `require_payer_optin: false` turns them off; the
			// yaml.Unmarshal-on-top-of-defaults merge keeps them on when omitted.
			RequirePayerSig:   true,
			RequirePayerOptIn: true,
			ReserveAbuseBan:   true,
			// Self-eviction watchdog is on by default — every operator wants
			// to know if it's been removed on chain. Seeded here so an
			// explicit `self_eviction: {enabled: false}` (or
			// NODE_ZS_SELF_EVICTION_ENABLED=false) turns it off; the
			// yaml.Unmarshal-on-top-of-defaults merge keeps it true when the
			// key is omitted, and keeps these tunables when only one is set.
			SelfEviction: SelfEvictionConfig{
				Enabled:   true,
				Interval:  eviction.DefaultSelfCheckInterval,
				Threshold: eviction.DefaultSelfCheckThreshold,
			},
			// Model-identity gate always on — every advertised model must carry
			// a checkable identity (a source pointer or a frontier match).
			// Seeded here so every Load()'d config enforces it; unlike other
			// *bool toggles seeded in this block (SelfEviction, IPSync, ...),
			// Require has no YAML tag (see ProvenanceConfig) so there is no
			// operator-facing way to turn it back off. A raw HayaiConfig{}
			// (tests / non-Load callers) leaves Require nil → gate off, so only
			// loaded production configs enforce it.
			Provenance: ProvenanceConfig{Require: boolPtr(true)},
			// HuggingFace Hub taxonomy discovery ON by default. A model's
			// `source: hf:...` exists precisely so the client/etc. can get
			// assured model details (params / family / quant) from HF, so the
			// lookup is on out of the box. Seeded here (same idiom as
			// Provenance/SelfEviction) so an explicit
			// `coordinates: {discover_huggingface: false}` opts out and the
			// yaml.Unmarshal-on-top-of-defaults merge keeps it on when omitted.
			// A raw HayaiConfig{} (tests / non-Load callers) leaves it false →
			// no HF egress unless the server is explicitly told to build it.
			Coordinates: CoordinatesDiscoveryConfig{DiscoverHuggingFace: true},
			MinCharge: MinChargeConfig{
				OutputTokens: defaultMinChargeOutputTokens,
				// AlgoTxns stays 0 — the µALGO-recovery component is
				// opt-in. Relies on Load's yaml.Unmarshal-on-top-of-
				// defaults merge so an operator who sets only algo_txns
				// keeps OutputTokens at the default.
			},
			Reserve: ReserveConfig{
				// EnforceInputBudget defaults ON — the inference-time check is
				// the operator's protection against a payer that under-declares
				// input_count, and shipping the realistic reserve without it
				// would be a silent underpayment hole. Set enforce_input_budget:
				// false to opt out (a trusted single-user node, or to diagnose
				// via the zs_reserve_input_budget_over_total metric first) — the
				// node logs a startup WARN in that state. A plain bool seeded
				// here, so the yaml.Unmarshal-on-top-of-defaults merge keeps it
				// true when omitted and honors an explicit false.
				EnforceInputBudget:       true,
				InputBudgetTolerance:     defaultReserveInputBudgetTolerance,
				ToolHeadroomPerIteration: defaultReserveToolHeadroom,
			},
			Oracle: OracleConfig{
				Source:          "coingecko",
				RefreshInterval: 30 * time.Second,
				MaxStaleness:    5 * time.Minute,
				MinAlgoUSD:      0.01,
				HTTPTimeout:     10 * time.Second,
			},
			SigningBalance: SigningBalanceConfig{
				PollInterval:   5 * time.Minute,
				Timeout:        10 * time.Second,
				WarnBelowAlgos: defaultWarnBelowAlgos,
				WarnBelowSOL:   defaultWarnBelowSOL,
			},
			BuiltinTools: BuiltinToolsConfig{
				MaxIterations:        20,
				MaxStalledIterations: 3,
				WebSearch: WebSearchToolConfig{
					MaxResults: 10,
					SafeSearch: "moderate",
					Timeout:    15 * time.Second,
				},
				ImageSearch: ImageSearchToolConfig{
					MaxResults: 10,
					SafeSearch: "moderate",
					Timeout:    15 * time.Second,
				},
				WebRead: WebReadToolConfig{
					MaxBytes:      64 * 1024,
					MaxDownload:   4 * 1024 * 1024,
					MaxConcurrent: webread.DefaultMaxConcurrent,
					Timeout:       15 * time.Second,
				},
				Favicons: FaviconsConfig{
					Timeout:       favicon.DefaultTimeout,
					MaxBytes:      favicon.DefaultMaxBytes,
					CacheMaxBytes: favicon.DefaultCacheMaxBytes,
					CacheTTL:      favicon.DefaultCacheTTL,
				},
			},
			// RateLimits is default-on: a public node gets healthy
			// per-IP / per-account throttles out of the box. Relies on
			// yaml.Unmarshal-on-top-of-defaults so a partial override
			// (e.g. setting only llm_per_ip) keeps these defaults for
			// the other buckets. Private deployments opt out with
			// `rate_limits: { enabled: false }`. See RateLimitsConfig.
			RateLimits: RateLimitsConfig{
				IdleEviction:      30 * time.Minute,
				MaxKeys:           100_000,
				ReservePerIP:      RateLimitBucket{RPS: 2, Burst: 5},
				ReservePerAccount: RateLimitBucket{RPS: 5, Burst: 10},
				LLMPerIP:          RateLimitBucket{RPS: 5, Burst: 20},
				DiscoveryPerIP:    RateLimitBucket{RPS: 20, Burst: 40},
				RelayPerIP:        RateLimitBucket{RPS: 10, Burst: 20},
				AttestationNonce:  RateLimitBucket{RPS: 1, Burst: 5},
			},
		},
		LLM: LLMConfig{
			// Provider stays "" here so an image-only YAML can omit the
			// whole `llm:` block — Load() promotes empty to
			// "openai_passthrough" only when ImageLLM.Provider is also
			// empty.
			// OpenAI.BaseURL is left empty here so each provider's
			// validate() branch can apply its own default
			// (api.openai.com / localhost:1234 / 127.0.0.1:8080) only
			// when the operator hasn't set one in YAML or env.
			OpenAI: OpenAIConfig{
				Timeout:        0,
				MaxRetries:     defaultLLMMaxRetries,
				RetryBaseDelay: defaultLLMRetryBaseDelay,
				RetryMaxDelay:  defaultLLMRetryMaxDelay,
				RetryTotalCap:  defaultLLMRetryTotalCap,
			},
			Local: LocalLLMConfig{
				BinaryPath:     "/usr/local/bin/llama-server",
				StartupTimeout: 60 * time.Second,
				Host:           "127.0.0.1",
				Port:           0,
				MaxLoaded:      1,
			},
			HealthCheck: HealthCheckConfig{
				Interval:         defaultLLMHealthCheckInterval,
				Timeout:          defaultLLMHealthCheckTimeout,
				FailureThreshold: defaultLLMHealthCheckFailureThreshold,
			},
		},
		TEE: TEEConfig{
			Mode: TEEModeNone,
			Attestation: TEEAttestationConfig{
				NRASURL:         "https://nras.attestation.nvidia.com",
				RefreshInterval: time.Hour,
			},
		},
		// ImageLLM defaults to the loopback ComfyUI port. Provider stays
		// empty here — only an operator who declares it explicitly (in
		// YAML or via NODE_IMAGE_LLM_PROVIDER) opts into the image-gen
		// path. The BaseURL default is harmless when Provider is empty
		// (validateImageLLM short-circuits) and means a `provider: comfyui`
		// override with no other image_llm config Just Works.
		ImageLLM: ImageLLMConfig{
			ComfyUI:      ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
			ComfyUICloud: ComfyUICloudConfig{BaseURL: "https://cloud.comfy.org/api"},
		},
	}
}

// Load reads YAML from path (missing file is tolerated), applies NODE_* env
// overrides, validates required fields, and returns the resolved config.
// imageSearchForceDisabled kills zs_image_search fleet-wide while its
// DuckDuckGo image backend is broken: Load() overrides image_search.enabled to
// false regardless of YAML/env, so the node never advertises or dispatches the
// tool. This is the single re-enable switch — flip it to false once a working
// image-search provider is wired up and image_search reverts to its normal,
// config-gated behavior (default-on; opt out per-node with
// image_search.enabled: false). The backing runtime (internal/tools/imagesearch)
// and all of the config plumbing are intentionally left intact.
const imageSearchForceDisabled = true

// ConfigYAMLEnv carries the whole config document, in place of a file.
//
// It exists for the attested-TEE deployment, where the configuration has to be
// INSIDE the measurement. dstack hashes the compose file verbatim — before
// `${VAR}` substitution — so a literal block scalar in the compose is measured,
// while the values dstack injects for declared env names are not. Putting the
// document there means one published `zs-node` release image serves every
// operator, and an operator's configuration is something a payer can read and
// check rather than something baked into a per-operator image nobody can
// reproduce.
//
// This is NOT a general-purpose alternative to a config file. Outside a TEE it
// buys nothing a file does not, and a value this large in an ordinary process
// environment shows up in `ps`, crash dumps, and child processes.
const ConfigYAMLEnv = "NODE_CONFIG_YAML"

func Load(path string) (*Config, error) {
	cfg := defaults()

	inline, inlineSet := os.LookupEnv(ConfigYAMLEnv)
	switch {
	case inlineSet:
		// SET-BUT-EMPTY IS AN ERROR, not "fall back to the file". The value
		// normally reaches the process through a compose, and a compose that
		// writes `${SOMETHING}` for an unset variable substitutes an empty
		// string — so the quiet reading of this case is a node booting on
		// nothing but defaults, in the one deployment whose entire claim is
		// that its configuration is the measured one.
		if strings.TrimSpace(inline) == "" {
			return nil, fmt.Errorf("%s is set but empty — it must carry the whole config document", ConfigYAMLEnv)
		}
		// A file alongside it is REFUSED rather than ignored. Preferring the
		// env silently would leave a config file on disk that looks like it is
		// in force and is not; preferring the file would make an unmeasured
		// file override the measured document, which is the property this
		// whole path exists to establish. Neither is safe to guess, and the
		// attested deployment ships no config file at all, so this can only
		// fire on a genuine mix-up.
		if path != "" {
			if _, err := os.Stat(path); err == nil {
				return nil, fmt.Errorf("both %s and a config file at %s are present — "+
					"remove one; the env value is the measured document in a TEE deployment "+
					"and a file must not be able to override it", ConfigYAMLEnv, path)
			}
		}
		if err := yaml.Unmarshal([]byte(inline), cfg); err != nil {
			return nil, fmt.Errorf("parse %s: %w", ConfigYAMLEnv, err)
		}
	case path != "":
		data, err := os.ReadFile(path)
		switch {
		case err == nil:
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse %s: %w", path, err)
			}
		case os.IsNotExist(err):
			// tolerated — all required values may come from env
		default:
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
	}

	// applyEnv runs after either source, unchanged. In a TEE that is the
	// unmeasured channel, and what bounds it is the measured `allowed_envs`
	// list — dstack injects only names declared there, and
	// attest.VerifyAppCompose is what checks that list contains nothing but
	// secrets. Outside a TEE it is the ordinary override path it has always
	// been.
	applyEnv(cfg)
	applyRailsEnv(cfg)

	// Algorand's defaults below must not reach a Solana node: a stamped
	// algod.network would read as the operator mixing the rails.
	rail, err := railOf(cfg.Chain.Rail)
	if err != nil {
		return nil, err
	}
	algorand := rail == ticket.RailAlgorand

	// Zero-config default network: a node with neither algod.network nor a raw
	// algod.endpoint set boots on mainnet (mirrors the proxy's embedded
	// build.DefaultNetwork). An explicit network or a raw endpoint always wins —
	// a raw endpoint with no network stays fully manual (no default stamped),
	// matching the proxy's "raw endpoint is fully manual" rule. This runs before
	// the escrow-preset gap-fill below so a defaulted mainnet node also picks up
	// the canonical mainnet ZeroSignalEscrow app id.
	if algorand && cfg.Algod.Network == "" && cfg.Algod.Endpoint == "" {
		cfg.Algod.Network = string(algod.NetworkMainnet)
	}

	// Embedded per-network escrow app id: when the operator selected a public
	// network (algod.network) but didn't pin zs.escrow_app_id, fall back to
	// the canonical ZeroSignalEscrow app id embedded for that network in proto's
	// shared algod package (the single source of truth, also consumed by the
	// proxy) so a mainnet / testnet node admits and settles against the right
	// contract without hand-configuring it. An explicit config / env value
	// always wins; localnet and unknown networks ship no preset, so the
	// escrow_app_id == 0 test-isolation lever is unaffected.
	if algorand && cfg.Zs.EscrowAppID == 0 {
		if id := algod.EscrowAppID(cfg.Algod.Network); id != 0 {
			cfg.Zs.EscrowAppID = id
		}
	}

	cfg.LLM.OpenAI.BaseURL = strings.TrimRight(cfg.LLM.OpenAI.BaseURL, "/")

	// llm.provider default: "openai_passthrough" is the historical
	// fallback so existing configs that set only NODE_LLM_OPENAI_API_KEY
	// keep loading byte-identically. When the operator has instead
	// configured an image backend and omitted the llm: block, we leave
	// Provider empty so validate() picks up image-only mode. The
	// explicit form (llm.provider: "" written in YAML) keeps working —
	// when both providers end up empty we promote to openai_passthrough
	// so the resulting "llm.openai.api_key is required" error is more
	// actionable than the generic "node serves nothing" message. The one
	// exception is relay-only mode (zs.relay_only: true), where both
	// providers empty is the intended config — leave them so validate()
	// admits the relay-only path instead of demanding an OpenAI api key.
	if !cfg.Zs.RelayOnly && cfg.LLM.Provider == "" && cfg.ImageLLM.Provider == "" {
		cfg.LLM.Provider = "openai_passthrough"
	}

	// zs_image_search is force-disabled fleet-wide while its backend is
	// broken — see imageSearchForceDisabled. Overriding the resolved value here
	// (rather than only the default) keeps nodes that pinned
	// image_search.enabled: true from advertising a broken tool, and keeps the
	// registry, /v1/zs/details, and the policy hash all reading
	// IsEnabled()==false consistently. The WARN fires only when an operator
	// explicitly opted in, so default configs disable silently.
	if imageSearchForceDisabled {
		bt := &cfg.Zs.BuiltinTools.ImageSearch
		if bt.Enabled != nil && *bt.Enabled {
			cfg.
				diag(slog.LevelWarn, "zs_image_search is force-disabled (its image-search backend is broken); image_search.enabled: true is being overridden to false. Re-enable by setting imageSearchForceDisabled=false once a working provider is wired up.")
		}
		bt.Enabled = boolPtr(false)
	}

	// Auto-derive an implicit "hf:<id>" source for org/model-shaped model ids
	// that declare none, so a model named exactly after its HF repo passes the
	// always-on provenance gate and joins cross-operator grouping without the
	// operator restating the id as a source. Runs before validate() so the
	// rescued models carry a (well-formed) source when the malformed-source
	// check and warnProvenanceGate run over them. Load-only, so a raw
	// HayaiConfig{} built in tests is unaffected — like the gate itself.
	cfg.diags = append(cfg.diags, inferModelSources(&cfg.Zs)...)
	// Complement: whitelisted models with public open weights (GLM today)
	// advertise their real HF repo as `source` so a hosted-API spelling clusters
	// with self-hosted / passthrough operators serving the same repo.
	cfg.diags = append(cfg.diags, applyFrontierHFSources(&cfg.Zs)...)

	// On Solana, validateChain refuses any algod setting; resolving one
	// first would report a typo in it instead.
	if algorand {
		if err := cfg.Algod.Resolve(); err != nil {
			return nil, err
		}
	}
	chainDiags, err := cfg.Chain.Resolve()
	if err != nil {
		return nil, err
	}
	cfg.diags = append(cfg.diags, chainDiags...)
	if err := validate(cfg); err != nil {
		return nil, err
	}
	if err := resolveRails(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	if v, ok := os.LookupEnv("NODE_SERVER_LISTEN"); ok {
		cfg.Server.Listen = v
	}
	if v, ok := os.LookupEnv("NODE_SERVER_PRIVATE_LISTEN"); ok {
		cfg.Server.PrivateListen = v
	}
	if v, ok := lookupDuration("NODE_SERVER_READ_TIMEOUT"); ok {
		cfg.Server.ReadTimeout = v
	}
	if v, ok := lookupDuration("NODE_SERVER_WRITE_TIMEOUT"); ok {
		cfg.Server.WriteTimeout = v
	}
	if v, ok := lookupDuration("NODE_SERVER_IDLE_TIMEOUT"); ok {
		cfg.Server.IdleTimeout = v
	}
	if v, ok := lookupDuration("NODE_SERVER_SSE_KEEPALIVE_INTERVAL"); ok {
		cfg.Server.SSEKeepAliveInterval = v
	}
	if v, ok := lookupDuration("NODE_SERVER_DRAIN_GRACE"); ok {
		cfg.Server.DrainGrace = v
	}
	if v, ok := lookupDuration("NODE_SERVER_DRAIN_TIMEOUT"); ok {
		cfg.Server.DrainTimeout = v
	}
	if v, ok := lookupDuration("NODE_SERVER_SHUTDOWN_TIMEOUT"); ok {
		cfg.Server.ShutdownTimeout = v
	}
	applyTLSEnv(&cfg.Server.TLS)

	if v, ok := os.LookupEnv("NODE_CHAIN_RAIL"); ok {
		cfg.Chain.Rail = v
	}
	if v, ok := os.LookupEnv("NODE_CHAIN_NETWORK"); ok {
		cfg.Chain.Network = v
	}
	if v, ok := os.LookupEnv("NODE_CHAIN_RPC_URL"); ok {
		cfg.Chain.RPCURL = v
	}
	if v, ok := os.LookupEnv("NODE_CHAIN_WS_URL"); ok {
		cfg.Chain.WSURL = v
	}
	if v, ok := os.LookupEnv("NODE_CHAIN_PROGRAM_ID"); ok {
		cfg.Chain.ProgramID = v
	}
	if v, ok := os.LookupEnv("NODE_ALGOD_NETWORK"); ok {
		cfg.Algod.Network = v
	}
	if v, ok := os.LookupEnv("NODE_ALGOD_ENDPOINT"); ok {
		cfg.Algod.Endpoint = v
	}
	if v, ok := os.LookupEnv("NODE_ALGOD_TOKEN"); ok {
		cfg.Algod.Token = v
	}

	if v, ok := os.LookupEnv("NODE_LOGGING_LEVEL"); ok {
		cfg.Logging.Level = v
	}
	if v, ok := os.LookupEnv("NODE_LOGGING_FORMAT"); ok {
		cfg.Logging.Format = v
	}

	if v, ok := os.LookupEnv("NODE_ZS_OPERATOR_ID"); ok {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			cfg.Zs.OperatorID = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_NODE_ID"); ok {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			cfg.Zs.NodeID = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_NFD_APP_ID"); ok {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			cfg.Zs.NFDAppID = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_NFD_RECORD_NAME"); ok {
		cfg.Zs.NFDRecordName = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("NODE_ZS_OWNER_ADDR"); ok {
		cfg.Zs.OwnerAddr = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_SIGNING_ADDR"); ok {
		cfg.Zs.SigningAddr = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_MAX_ACTIVE_TICKETS"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Zs.MaxActiveTickets = n
		}
	}
	if v, ok := lookupDuration("NODE_ZS_TICKET_TTL"); ok {
		cfg.Zs.TicketTTL = v
	}
	if v, ok := lookupDuration("NODE_ZS_DEFAULT_EXPIRES_AFTER"); ok {
		cfg.Zs.DefaultExpiresAfter = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_INJECT_SAFETY_IDENTIFIER"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Zs.InjectSafetyIdentifier = b
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_RELAY_ONLY"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Zs.RelayOnly = b
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_ESCROW_APP_ID"); ok {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			cfg.Zs.EscrowAppID = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_ALLOW_PRIVATE_RELAY_TARGETS"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Zs.AllowPrivateRelayTargets = b
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_SELF_EVICTION_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Zs.SelfEviction.Enabled = b
		}
	}
	if v, ok := lookupDuration("NODE_ZS_SELF_EVICTION_INTERVAL"); ok {
		cfg.Zs.SelfEviction.Interval = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_SELF_EVICTION_THRESHOLD"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Zs.SelfEviction.Threshold = n
		}
	}
	if v, ok := lookupDuration("NODE_ZS_MEMPOOL_POLL_TIMEOUT"); ok {
		cfg.Zs.MempoolPollTimeout = v
	}
	if v, ok := lookupDuration("NODE_ZS_MEMPOOL_POLL_INTERVAL"); ok {
		cfg.Zs.MempoolPollInterval = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_SETTLEMENT_DB_PATH"); ok {
		cfg.Zs.SettlementDBPath = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_SETTLEMENT_WATCHDOG_SECONDS"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Zs.SettlementWatchdogSeconds = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_SETTLEMENT_LAPSE_GRACE_SECONDS"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Zs.SettlementLapseGraceSeconds = n
		}
	}
	if v, ok := lookupDuration("NODE_ZS_SETTLEMENT_RETENTION"); ok {
		cfg.Zs.SettlementRetention = v
	}
	if v, ok := lookupDuration("NODE_ZS_SETTLEMENT_RETENTION_INTERVAL"); ok {
		cfg.Zs.SettlementRetentionInterval = v
	}

	if v, ok := os.LookupEnv("NODE_ZS_NFD_API_URL"); ok {
		cfg.Zs.NFD.APIURL = v
	}

	applyBuiltinToolsEnv(&cfg.Zs.BuiltinTools)
	applyReserveEnv(&cfg.Zs.Reserve)

	if v, ok := os.LookupEnv("NODE_LLM_PROVIDER"); ok {
		cfg.LLM.Provider = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_OPENAI_BASE_URL"); ok {
		cfg.LLM.OpenAI.BaseURL = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_OPENAI_API_KEY"); ok {
		cfg.LLM.OpenAI.APIKey = v
	}
	if v, ok := lookupDuration("NODE_LLM_OPENAI_TIMEOUT"); ok {
		cfg.LLM.OpenAI.Timeout = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_OPENAI_MAX_RETRIES"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.LLM.OpenAI.MaxRetries = n
		}
	}
	if v, ok := lookupDuration("NODE_LLM_OPENAI_RETRY_BASE_DELAY"); ok {
		cfg.LLM.OpenAI.RetryBaseDelay = v
	}
	if v, ok := lookupDuration("NODE_LLM_OPENAI_RETRY_MAX_DELAY"); ok {
		cfg.LLM.OpenAI.RetryMaxDelay = v
	}
	if v, ok := lookupDuration("NODE_LLM_OPENAI_RETRY_TOTAL_CAP"); ok {
		cfg.LLM.OpenAI.RetryTotalCap = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_OPENAI_TRANSLATE_RESPONSES_TO_CHAT"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.LLM.OpenAI.TranslateResponsesToChat = boolPtr(b)
		}
	}
	if v, ok := os.LookupEnv("NODE_LLM_OPENAI_DEBUG_DUMP_ERRORS"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.LLM.OpenAI.DebugDumpErrors = b
		}
	}
	if v, ok := os.LookupEnv("NODE_LLM_OPENAI_LOG_RAW_USAGE"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.LLM.OpenAI.LogRawUsage = b
		}
	}

	if v, ok := os.LookupEnv("NODE_IMAGE_LLM_PROVIDER"); ok {
		cfg.ImageLLM.Provider = v
	}
	if v, ok := os.LookupEnv("NODE_IMAGE_LLM_COMFYUI_BASE_URL"); ok {
		cfg.ImageLLM.ComfyUI.BaseURL = v
	}
	if v, ok := os.LookupEnv("NODE_IMAGE_LLM_COMFYUI_DATA_DIR"); ok {
		cfg.ImageLLM.ComfyUI.DataDir = v
	}
	if v, ok := os.LookupEnv("NODE_IMAGE_LLM_COMFYUI_CLOUD_BASE_URL"); ok {
		cfg.ImageLLM.ComfyUICloud.BaseURL = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_COMFYUI_CLOUD_API_KEY"); ok {
		cfg.ImageLLM.ComfyUICloud.APIKey = v
	}
	if v, ok := os.LookupEnv("NODE_IMAGE_LLM_OPENAI_BASE_URL"); ok {
		cfg.ImageLLM.OpenAI.BaseURL = v
	}
	if v, ok := os.LookupEnv("NODE_IMAGE_LLM_OPENAI_API_KEY"); ok {
		cfg.ImageLLM.OpenAI.APIKey = v
	}

	if v, ok := lookupDuration("NODE_LLM_HEALTH_CHECK_INTERVAL"); ok {
		cfg.LLM.HealthCheck.Interval = v
	}
	if v, ok := lookupDuration("NODE_LLM_HEALTH_CHECK_TIMEOUT"); ok {
		cfg.LLM.HealthCheck.Timeout = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_HEALTH_CHECK_FAILURE_THRESHOLD"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.LLM.HealthCheck.FailureThreshold = n
		}
	}

	if v, ok := os.LookupEnv("NODE_LLM_VERTEXAI_PROJECT"); ok {
		cfg.LLM.VertexAI.Project = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_VERTEXAI_LOCATION"); ok {
		cfg.LLM.VertexAI.Location = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_VERTEXAI_ENDPOINT"); ok {
		cfg.LLM.VertexAI.Endpoint = v
	}
	if v, ok := lookupDuration("NODE_LLM_VERTEXAI_TIMEOUT"); ok {
		cfg.LLM.VertexAI.Timeout = v
	}

	if v, ok := os.LookupEnv("NODE_LLM_LOCAL_BINARY_PATH"); ok {
		cfg.LLM.Local.BinaryPath = v
	}
	if v, ok := lookupDuration("NODE_LLM_LOCAL_STARTUP_TIMEOUT"); ok {
		cfg.LLM.Local.StartupTimeout = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_LOCAL_HOST"); ok {
		cfg.LLM.Local.Host = v
	}
	if v, ok := os.LookupEnv("NODE_LLM_LOCAL_PORT"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.LLM.Local.Port = n
		}
	}
	if v, ok := os.LookupEnv("NODE_LLM_LOCAL_PARALLEL_SLOTS"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.LLM.Local.ParallelSlots = n
		}
	}
	if v, ok := os.LookupEnv("NODE_LLM_LOCAL_VERBOSE_LLAMA"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.LLM.Local.VerboseLlama = b
		}
	}

	if v, ok := os.LookupEnv("NODE_TEE_MODE"); ok {
		cfg.TEE.Mode = v
	}
	if v, ok := os.LookupEnv("NODE_TEE_ATTESTATION_NRAS_URL"); ok {
		cfg.TEE.Attestation.NRASURL = v
	}
	if v, ok := lookupDuration("NODE_TEE_ATTESTATION_REFRESH_INTERVAL"); ok {
		cfg.TEE.Attestation.RefreshInterval = v
	}
	if v, ok := os.LookupEnv("NODE_TEE_ATTESTATION_EVIDENCE_CACHE_PATH"); ok {
		cfg.TEE.Attestation.EvidenceCachePath = v
	}
	if v, ok := os.LookupEnv("NODE_TEE_ATTESTATION_PCCS_URL"); ok {
		cfg.TEE.Attestation.PCCSURL = v
	}
}

// applyTLSEnv threads NODE_SERVER_TLS_* env vars onto the config struct.
// Existing YAML keys are preserved unless the env explicitly overrides them.
func applyTLSEnv(t *TLSConfig) {
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_MODE"); ok {
		t.Mode = v
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_MANUAL_CERT_PATH"); ok {
		t.Manual.CertPath = v
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_MANUAL_KEY_PATH"); ok {
		t.Manual.KeyPath = v
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_ACME_DOMAINS"); ok {
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		t.ACME.Domains = out
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_ACME_EMAIL"); ok {
		t.ACME.Email = v
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_ACME_CACHE_DIR"); ok {
		t.ACME.CacheDir = v
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_ACME_DIRECTORY_URL"); ok {
		t.ACME.DirectoryURL = v
	}
	if v, ok := lookupDuration("NODE_SERVER_TLS_ACME_PROPAGATION_DELAY"); ok {
		t.ACME.PropagationDelay = v
	}
	if v, ok := lookupDuration("NODE_SERVER_TLS_ACME_PROPAGATION_TIMEOUT"); ok {
		t.ACME.PropagationTimeout = v
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_IP_SYNC_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			t.IPSync.Enabled = b
		}
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_IP_SYNC_IPV4"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			t.IPSync.IPv4 = boolPtr(b)
		}
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_IP_SYNC_IPV6"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			t.IPSync.IPv6 = boolPtr(b)
		}
	}
	if v, ok := lookupDuration("NODE_SERVER_TLS_IP_SYNC_INTERVAL"); ok {
		t.IPSync.Interval = v
	}
	if v, ok := lookupDuration("NODE_SERVER_TLS_IP_SYNC_TTL"); ok {
		t.IPSync.TTL = v
	}
	if v, ok := os.LookupEnv("NODE_SERVER_TLS_IP_SYNC_URL_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			t.IPSync.URL.Enabled = boolPtr(b)
		}
	}
}

// applyBuiltinToolsEnv threads NODE_ZS_BUILTIN_TOOLS_* env vars onto
// the config struct. Per-tool pointers use boolPtr so the tri-state
// (unset / explicit-true / explicit-false) survives YAML + env.
// applyReserveEnv threads NODE_ZS_RESERVE_* env vars onto the reserve
// config. Mirrors applyBuiltinToolsEnv's shape.
func applyReserveEnv(rc *ReserveConfig) {
	if v, ok := os.LookupEnv("NODE_ZS_RESERVE_ENFORCE_INPUT_BUDGET"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			rc.EnforceInputBudget = b
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_RESERVE_INPUT_BUDGET_TOLERANCE"); ok {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			rc.InputBudgetTolerance = f
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_RESERVE_TOOL_HEADROOM_PER_ITERATION"); ok {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			rc.ToolHeadroomPerIteration = n
		}
	}
}

func applyBuiltinToolsEnv(bt *BuiltinToolsConfig) {
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			bt.Enabled = boolPtr(b)
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_MAX_ITERATIONS"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			bt.MaxIterations = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_MAX_STALLED_ITERATIONS"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			bt.MaxStalledIterations = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_WEB_SEARCH_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			bt.WebSearch.Enabled = boolPtr(b)
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_WEB_SEARCH_MAX_RESULTS"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			bt.WebSearch.MaxResults = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_WEB_SEARCH_SAFE_SEARCH"); ok {
		bt.WebSearch.SafeSearch = v
	}
	if v, ok := lookupDuration("NODE_ZS_BUILTIN_TOOLS_WEB_SEARCH_TIMEOUT"); ok {
		bt.WebSearch.Timeout = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_IMAGE_SEARCH_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			bt.ImageSearch.Enabled = boolPtr(b)
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_IMAGE_SEARCH_MAX_RESULTS"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			bt.ImageSearch.MaxResults = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_IMAGE_SEARCH_SAFE_SEARCH"); ok {
		bt.ImageSearch.SafeSearch = v
	}
	if v, ok := lookupDuration("NODE_ZS_BUILTIN_TOOLS_IMAGE_SEARCH_TIMEOUT"); ok {
		bt.ImageSearch.Timeout = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			bt.WebRead.Enabled = boolPtr(b)
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_MAX_BYTES"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			bt.WebRead.MaxBytes = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_MAX_DOWNLOAD"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			bt.WebRead.MaxDownload = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_MAX_CONCURRENT"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			bt.WebRead.MaxConcurrent = n
		}
	}
	if v, ok := lookupDuration("NODE_ZS_BUILTIN_TOOLS_WEB_READ_TIMEOUT"); ok {
		bt.WebRead.Timeout = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_WEB_READ_ALLOW_PRIVATE_TARGETS"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			bt.WebRead.AllowPrivateTargets = b
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_FAVICONS_ENABLED"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			bt.Favicons.Enabled = boolPtr(b)
		}
	}
	if v, ok := lookupDuration("NODE_ZS_BUILTIN_TOOLS_FAVICONS_TIMEOUT"); ok {
		bt.Favicons.Timeout = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_FAVICONS_MAX_BYTES"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			bt.Favicons.MaxBytes = n
		}
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_FAVICONS_CACHE_MAX_BYTES"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			bt.Favicons.CacheMaxBytes = n
		}
	}
	if v, ok := lookupDuration("NODE_ZS_BUILTIN_TOOLS_FAVICONS_CACHE_TTL"); ok {
		bt.Favicons.CacheTTL = v
	}
	if v, ok := os.LookupEnv("NODE_ZS_BUILTIN_TOOLS_FAVICONS_ALLOW_PRIVATE_TARGETS"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			bt.Favicons.AllowPrivateTargets = b
		}
	}
}

func boolPtr(b bool) *bool { return &b }

// BuiltinToolsEnabled is the canonical reader for the tri-state
// enabled flag: nil → default-true, explicit value → that value.
func (c BuiltinToolsConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// IsEnabled mirrors BuiltinToolsConfig.IsEnabled for per-tool configs.
func (c WebSearchToolConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

func (c ImageSearchToolConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

func (c WebReadToolConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

func lookupDuration(key string) (time.Duration, bool) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return 0, false
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, false
	}
	return d, true
}

func validate(cfg *Config) error {
	if cfg.Server.Listen == "" {
		return fmt.Errorf("server.listen is required")
	}
	// Before the TLS checks: on Solana, an error about an ip_sync or ACME
	// setting, or their algod network, would name the wrong fix.
	if err := validateChain(cfg); err != nil {
		return err
	}
	if err := validateTLS(&cfg.Server.TLS); err != nil {
		return err
	}
	if err := validateTLSCrossRefs(cfg); err != nil {
		return err
	}
	if err := refuseBaseURLUserinfo(cfg); err != nil {
		return err
	}
	// A negative sse_keepalive_interval is almost certainly a typo: it would
	// silently disable the streaming keepalive (startHeartbeat treats <=0 as
	// off), removing the protection that keeps a long-prefill stream from being
	// reset by an intermediary idle timeout. Clamp it to 0 (explicitly
	// disabled) and say so loudly; a deliberate 0 stays silent.
	if cfg.Server.SSEKeepAliveInterval < 0 {
		cfg.diag(slog.LevelWarn, "server.sse_keepalive_interval is negative — clamping to 0 (streaming keepalive disabled). Set a positive duration (e.g. 15s) to keep long-prefill streams alive through an intermediary idle timeout.",
			slog.Duration("configured", cfg.Server.SSEKeepAliveInterval))
		cfg.Server.SSEKeepAliveInterval = 0
	}
	// A negative drain budget would otherwise read as "skip the stage" via the
	// <= 0 checks downstream, silently restoring the kill-in-flight-work
	// behavior the drain exists to prevent. Clamp loudly; a deliberate 0 is a
	// documented opt-out and stays silent.
	for _, d := range []struct {
		name string
		val  *time.Duration
	}{
		{"server.drain_grace", &cfg.Server.DrainGrace},
		{"server.drain_timeout", &cfg.Server.DrainTimeout},
		{"server.shutdown_timeout", &cfg.Server.ShutdownTimeout},
	} {
		if *d.val < 0 {
			cfg.diag(slog.LevelWarn, d.name+" is negative — clamping to 0 (that shutdown stage is skipped).",
				slog.Duration("configured", *d.val))
			*d.val = 0
		}
	}
	// A zero shutdown timeout makes srv.Shutdown wait forever on a connection
	// that never closes, hanging the process past any orchestrator deadline —
	// which then SIGKILLs, the outcome the drain exists to avoid. Inference has
	// already finished by this stage (DrainTimeout owns that wait), so a bounded
	// close is always what an operator wants here.
	if cfg.Server.ShutdownTimeout == 0 {
		cfg.Server.ShutdownTimeout = 30 * time.Second
	}
	switch cfg.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level must be one of debug|info|warn|error, got %q", cfg.Logging.Level)
	}
	switch cfg.Logging.Format {
	case "text", "json":
	default:
		return fmt.Errorf("logging.format must be one of text|json, got %q", cfg.Logging.Format)
	}

	// Sanity-check algod endpoint when populated; required content is
	// enforced separately in validateHayaiPayment when escrow_app_id is set.
	if cfg.Algod.ResolvedEndpoint != "" {
		if !strings.HasPrefix(cfg.Algod.ResolvedEndpoint, "http://") && !strings.HasPrefix(cfg.Algod.ResolvedEndpoint, "https://") {
			return fmt.Errorf("algod.endpoint must start with http:// or https://")
		}
	}

	// Reservation/admission (§3a) fields. OwnerAddr is loaded from the on-chain
	// operator box and SigningAddr from the on-chain node box in main.go (using
	// operator_id + node_id + escrow_app_id — operator/node split) so they are
	// NOT required in config. If set here, owner_addr overrides the chain's,
	// while signing_addr must match the node's on-chain key or boot refuses.
	if cfg.Zs.OperatorID == 0 {
		return fmt.Errorf("zs.operator_id is required (id 0 is reserved)")
	}
	if cfg.Zs.NodeID == 0 {
		return fmt.Errorf("zs.node_id is required (id 0 is reserved)")
	}
	// nfd_record_name is node-local DNS publishing intent (empty = apex).
	// Trim first so a YAML value with stray whitespace is normalized the
	// same way the NODE_ZS_NFD_RECORD_NAME env path already trims it,
	// then validate unconditionally — even when ip_sync/acme are off — so
	// a typo fails loudly at load rather than lurking until the operator
	// later enables a consumer.
	cfg.Zs.NFDRecordName = strings.TrimSpace(cfg.Zs.NFDRecordName)
	if err := nfd.ValidateRecordLabel(cfg.Zs.NFDRecordName); err != nil {
		return fmt.Errorf("zs.nfd_record_name: %w", err)
	}
	// Validate addresses only when explicitly set (config override path);
	// validateChain checks a Solana node's.
	if !cfg.Chain.Solana() {
		if cfg.Zs.OwnerAddr != "" {
			if _, err := ticket.DecodeAlgorandAddress(cfg.Zs.OwnerAddr); err != nil {
				return fmt.Errorf("zs.owner_addr: %w", err)
			}
		}
		if cfg.Zs.SigningAddr != "" {
			if _, err := ticket.DecodeAlgorandAddress(cfg.Zs.SigningAddr); err != nil {
				return fmt.Errorf("zs.signing_addr: %w", err)
			}
		}
	}
	if cfg.Zs.MaxActiveTickets <= 0 {
		return fmt.Errorf("zs.max_active_tickets must be > 0, got %d", cfg.Zs.MaxActiveTickets)
	}
	if cfg.Zs.PayerSlotCap < 0 {
		return fmt.Errorf("zs.payer_slot_cap must be >= 0 (0 disables the per-payer cap), got %d", cfg.Zs.PayerSlotCap)
	}
	if cfg.Zs.TicketTTL <= 0 {
		return fmt.Errorf("zs.ticket_ttl must be > 0")
	}
	// DefaultExpiresAfter is the fallback signed Ticket.ExpiresAt for
	// models without a per-model expires_after. Same floor rule as the
	// per-model value: it is the *longer* settlement-complete deadline,
	// so it can never be shorter than the open-call admission window
	// (ticket_ttl) — a shorter value would make a freshly admitted
	// ticket simultaneously refundable. Negative is always a typo.
	if cfg.Zs.DefaultExpiresAfter < 0 {
		return fmt.Errorf("zs.default_expires_after must be >= 0; got %v", cfg.Zs.DefaultExpiresAfter)
	}
	if cfg.Zs.DefaultExpiresAfter > 0 && cfg.Zs.DefaultExpiresAfter < cfg.Zs.TicketTTL {
		return fmt.Errorf("zs.default_expires_after (%v) must be >= zs.ticket_ttl (%v); it is the settlement-complete deadline, not the open-call admission window",
			cfg.Zs.DefaultExpiresAfter, cfg.Zs.TicketTTL)
	}
	// SettlementWatchdogSeconds: default 30s. The zero-value reading
	// is "fire immediately on Nudge"; without an explicit default the
	// driver pre-empts the proxy's atomic settle and burns a wasted
	// txn (lands as `ticket not found` after the proxy finalizes).
	// Operators can opt out by setting -1 (which we interpret as 0).
	if cfg.Zs.SettlementWatchdogSeconds == 0 {
		cfg.Zs.SettlementWatchdogSeconds = 30
	} else if cfg.Zs.SettlementWatchdogSeconds < 0 {
		cfg.Zs.SettlementWatchdogSeconds = 0
	}
	// SettlementRetention / SettlementRetentionInterval: zero → default,
	// negative → leave as-is (the janitor wiring in main.go treats any
	// non-positive value as disabled). 30-day retention with a 1-hour
	// sweep cadence is the documented default.
	if cfg.Zs.SettlementRetention == 0 {
		cfg.Zs.SettlementRetention = 720 * time.Hour
	}
	if cfg.Zs.SettlementRetentionInterval == 0 {
		cfg.Zs.SettlementRetentionInterval = time.Hour
	}
	hasDefault := cfg.Zs.DefaultPricing != nil
	if hasDefault {
		p := *cfg.Zs.DefaultPricing
		// A default of `{}` (neither rate set) is not a price — it's the
		// "I forgot to fill this in" config. Make the operator commit:
		// real rates, or an explicit `0`/`0` for a deliberately free node.
		if p.isPlaceholder() {
			return fmt.Errorf("zs.default_pricing: set input_rate and/or output_rate (use 0 for a free side; set both to 0 for a free node)")
		}
		if err := validatePricingRates("zs.default_pricing", p.resolved()); err != nil {
			return err
		}
		if err := validateLongContextPricing("zs.default_pricing", p); err != nil {
			return err
		}
	}
	if !hasDefault && len(cfg.Zs.Models) == 0 && !cfg.Zs.RelayOnly {
		return fmt.Errorf("zs: set zs.default_pricing or list at least one model under zs.models")
	}
	if err := validateToolPricing("zs.tool_pricing", cfg.Zs.ToolPricing); err != nil {
		return err
	}
	for model, entry := range cfg.Zs.Models {
		if err := validateToolPricing(fmt.Sprintf("zs.models[%q]", model), entry.ToolPricing); err != nil {
			return err
		}
		if entry.MaxActiveTickets < 0 {
			return fmt.Errorf("zs.models[%q].max_active_tickets must be positive when set; omit or remove it to inherit zs.max_active_tickets; got %d", model, entry.MaxActiveTickets)
		}
		if entry.PayerSlotCap < 0 {
			return fmt.Errorf("zs.models[%q].payer_slot_cap must be >= 0 (0 inherits zs.payer_slot_cap), got %d", model, entry.PayerSlotCap)
		}
		// ExpiresAfter drives the signed Ticket.ExpiresAt; negative is
		// always a typo (e.g. `-30s`). A positive value shorter than the
		// global ticket_ttl would put the signed expiry inside the
		// open-call admission window — the client could be allowed to
		// submit a request that the contract simultaneously considers
		// refundable. Reject with an explanatory message so the operator
		// fixes the relationship rather than ships a self-conflicting
		// config. Zero is the inheritance sentinel and stays valid.
		if entry.ExpiresAfter < 0 {
			return fmt.Errorf("zs.models[%q].expires_after must be > 0 when set; got %v", model, entry.ExpiresAfter)
		}
		// A declared source must be a well-formed pointer
		// ("hf:org/model[@revision]"). A typo is a hard error rather than a
		// silently-ignored field, because under the provenance gate it is the
		// model's identity. Omitting it entirely is allowed here (the gate runs
		// at advertise time, where a frontier-whitelisted id with no source still
		// passes); only a present-but-malformed value is rejected.
		if entry.Source != "" && !provenance.IsWellFormedRef(entry.Source) {
			return fmt.Errorf("zs.models[%q].source %q is malformed; expected \"hf:org/model\" or \"hf:org/model@revision\"", model, entry.Source)
		}
		// A precomputed weights digest pin must be well-formed ("sha256:<64
		// hex>"); a typo is a hard error. Missing weight Files are NOT validated
		// here — they degrade to "unverifiable" at advertise time rather than
		// failing startup (the digest is advisory and must never block boot).
		if entry.Weights != nil && entry.Weights.Digest != "" && !IsWellFormedDigest(entry.Weights.Digest) {
			return fmt.Errorf("zs.models[%q].weights.digest %q is malformed; expected \"sha256:<64 hex>\"", model, entry.Weights.Digest)
		}
		if entry.ExpiresAfter > 0 && entry.ExpiresAfter < cfg.Zs.TicketTTL {
			return fmt.Errorf("zs.models[%q].expires_after (%v) must be >= zs.ticket_ttl (%v); the signed ExpiresAt is the *longer* settlement-complete deadline, not the open-call admission window",
				model, entry.ExpiresAfter, cfg.Zs.TicketTTL)
		}
		// Pricing nil OR `{}` (placeholder) both mean "inherit
		// default_pricing" — useful when the operator wants to enumerate
		// served models explicitly without retyping rates that match the
		// default. It is NOT a free model: a free model must be stated
		// outright with `input_rate: 0` and `output_rate: 0`. Without a
		// default to inherit, an unfinished config (no pricing, no
		// default) is rejected at startup so a forgotten rate can't slip
		// through as $0.
		//
		// A dedicated image-route model (`image:`) is exempt: it produces no
		// tokens and is priced entirely by image_rate / image_edit_rate
		// (validated in validateImageLLM), so a token pricing block would be
		// pure ceremony. Reserve serves it with zero token rates; the ticket's
		// max_price comes from imageprice, not the token rates. A chat model
		// carrying `image_tools:` is NOT exempt — it still bills chat tokens.
		if entry.Pricing == nil || entry.Pricing.isPlaceholder() {
			// A long_context tier needs its own base rates to surcharge from; a
			// placeholder has none. Reject rather than silently inherit the default's
			// tier (which would surprise an operator who set a per-model threshold).
			if entry.Pricing != nil && entry.Pricing.LongContext != nil {
				return fmt.Errorf("zs.models[%q].pricing: long_context set on a placeholder pricing block (no input_rate/output_rate) — a long-context tier needs its own base rates; set them here or move long_context to zs.default_pricing", model)
			}
			if !hasDefault && entry.Image == nil {
				return fmt.Errorf("zs.models[%q]: no pricing set — give it pricing.input_rate/output_rate, set both to 0 to offer it free, or set zs.default_pricing for it to inherit", model)
			}
			continue
		}
		if err := validatePricingRates(fmt.Sprintf("zs.models[%q].pricing", model), entry.Pricing.resolved()); err != nil {
			return err
		}
		if err := validateLongContextPricing(fmt.Sprintf("zs.models[%q].pricing", model), *entry.Pricing); err != nil {
			return err
		}
		// A per-model tier whose threshold is at or above that model's own declared
		// context window can NEVER fire, so the surcharge is dead config: reserve
		// clamps input_count to context_window − max_output_count (tokenize.
		// ReserveInputCount), and max_output_count is always >= 1, so the clamped
		// count is strictly below context_window and IsLongContext is false for
		// every request. The operator would pay the upstream's high rate and bill
		// the base one, silently, forever. This is exactly the shape the old
		// workaround left behind — `context_window: 200000` capped at the threshold
		// to force a reject — so an operator adding `long_context` without raising
		// the window lands here, which is precisely who needs telling.
		//
		// Only checked when BOTH are declared on the same model: an inherited
		// default_pricing tier legitimately spans models with different windows
		// (reachable on some, not on others), and context_window == 0 means "no
		// declared cap", where discovery supplies the ceiling at runtime and the
		// tier may well be reachable.
		if lc := entry.Pricing.LongContext; lc != nil && lc.ThresholdTokens > 0 &&
			entry.Context != nil && entry.Context.ContextWindow > 0 &&
			lc.ThresholdTokens >= entry.Context.ContextWindow {
			return fmt.Errorf("zs.models[%q]: pricing.long_context.threshold_tokens (%d) must be < context.context_window (%d) — reserve clamps input_count to context_window minus max_output_count, so a threshold at or above the window can never be reached and the surcharge would never bill. Raise context_window to the model's true max, or lower the threshold",
				model, lc.ThresholdTokens, entry.Context.ContextWindow)
		}
	}
	if err := validateOracleConfig(&cfg.Zs.Oracle); err != nil {
		return err
	}

	if err := validateSigningBalanceConfig(&cfg.Zs.SigningBalance); err != nil {
		return err
	}

	if err := validateMinChargeConfig(&cfg.Zs.MinCharge); err != nil {
		return err
	}

	warnReserveEnforcementOff(cfg)
	warnUnroutableOutputCap(cfg)
	warnSigningBalanceBelowRoutingFloor(cfg)

	if err := validateHayaiPayment(cfg); err != nil {
		return err
	}
	validateSelfEviction(cfg)

	if err := validateBuiltinTools(&cfg.Zs.BuiltinTools); err != nil {
		return err
	}

	if err := validateRateLimits(&cfg.Zs.RateLimits); err != nil {
		return err
	}

	if err := validateLLMHealthCheck(&cfg.LLM.HealthCheck); err != nil {
		return err
	}

	// Relay-only mode is validated up front: it requires both inference
	// backends off and no declared models, so it must be checked before
	// the provider switch below (which would otherwise route a stray
	// llm.provider into a backend-specific branch and bypass these
	// invariants).
	if cfg.Zs.RelayOnly {
		if err := validateRelayOnly(cfg); err != nil {
			return err
		}
	}

	switch cfg.LLM.Provider {
	case "":
		// Relay-only mode (validated above by validateRelayOnly): no text
		// or image inference to configure, so skip the image-only checks.
		if cfg.Zs.RelayOnly {
			break
		}
		// Image-only operator mode: no text LLM, only the image backend.
		// Symmetric with `image_llm.provider: ""` validated by
		// validateImageLLM. All llm.openai.* / llm.local.* / llm.vertexai.*
		// validation is skipped — those fields are inert when text
		// inference is off.
		//
		// Defense-in-depth: Load()'s inference normally promotes the
		// (both-empty) case to "openai_passthrough" before validate
		// runs, so the ImageLLM.Provider == "" guard below is
		// unreachable on the production path. Kept so a future refactor
		// that bypasses the inference still fails fast with a clear
		// message instead of falling through into image-only mode with
		// no image backend.
		if cfg.ImageLLM.Provider == "" {
			return fmt.Errorf("llm.provider is empty (text inference disabled) but image_llm.provider is also empty — set image_llm.provider (e.g. comfyui) to enable image-only mode, set llm.provider to a supported text backend, or set zs.relay_only: true to run a relay-only node")
		}
		for id, m := range cfg.Zs.Models {
			if m.Image == nil {
				return fmt.Errorf("zs.models[%q] is a text model but llm.provider is empty (text inference disabled) — set llm.provider to a supported text backend or remove the text-only model", id)
			}
		}
	case "openai_passthrough":
		if cfg.LLM.OpenAI.BaseURL == "" {
			cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
		}
		if !strings.HasPrefix(cfg.LLM.OpenAI.BaseURL, "http://") && !strings.HasPrefix(cfg.LLM.OpenAI.BaseURL, "https://") {
			return fmt.Errorf("llm.openai.base_url must start with http:// or https://")
		}
		if cfg.LLM.OpenAI.APIKey == "" {
			return fmt.Errorf("llm.openai.api_key is required (set in config or via NODE_LLM_OPENAI_API_KEY)")
		}
		warnIfBaseURLLacksAPIPath(cfg, "openai_passthrough", cfg.LLM.OpenAI.BaseURL)
	case "lmstudio":
		// LM Studio's local server is OpenAI-compatible; reuse llm.openai.*
		// for connection settings. Default to LM Studio's stock loopback
		// port when unset. api_key is optional (LM Studio doesn't auth by
		// default). translate_responses_to_chat defaults to false — recent
		// LM Studio builds implement /v1/responses natively, including
		// previous_response_id session continuity and reasoning summaries,
		// which the chat-completions translator can't preserve. Operators
		// pinning an older LM Studio without /v1/responses can opt in to
		// the translation explicitly.
		if cfg.LLM.OpenAI.BaseURL == "" {
			cfg.LLM.OpenAI.BaseURL = "http://localhost:1234/v1"
		}
		if !strings.HasPrefix(cfg.LLM.OpenAI.BaseURL, "http://") && !strings.HasPrefix(cfg.LLM.OpenAI.BaseURL, "https://") {
			return fmt.Errorf("llm.openai.base_url must start with http:// or https://")
		}
		warnIfBaseURLLacksAPIPath(cfg, "lmstudio", cfg.LLM.OpenAI.BaseURL)
	case "llamacpp":
		// External llama-server (not the supervised provider=local).
		// Default to llama.cpp's stock port; api_key optional;
		// translate_responses_to_chat defaults to true (llama-server has
		// no /v1/responses endpoint).
		if cfg.LLM.OpenAI.BaseURL == "" {
			cfg.LLM.OpenAI.BaseURL = "http://127.0.0.1:8080/v1"
		}
		if !strings.HasPrefix(cfg.LLM.OpenAI.BaseURL, "http://") && !strings.HasPrefix(cfg.LLM.OpenAI.BaseURL, "https://") {
			return fmt.Errorf("llm.openai.base_url must start with http:// or https://")
		}
		if cfg.LLM.OpenAI.TranslateResponsesToChat == nil {
			cfg.LLM.OpenAI.TranslateResponsesToChat = boolPtr(true)
		}
		warnIfBaseURLLacksAPIPath(cfg, "llamacpp", cfg.LLM.OpenAI.BaseURL)
	case "kronk":
		// External Kronk server (github.com/ardanlabs/kronk) — an
		// OpenAI-compatible multi-model pool. Default to Kronk's stock port;
		// api_key optional (its authorization mode defaults to open);
		// translate_responses_to_chat defaults to false, since Kronk serves
		// /v1/responses as a first-class endpoint.
		if cfg.LLM.OpenAI.BaseURL == "" {
			cfg.LLM.OpenAI.BaseURL = "http://127.0.0.1:11435/v1"
		}
		if !strings.HasPrefix(cfg.LLM.OpenAI.BaseURL, "http://") && !strings.HasPrefix(cfg.LLM.OpenAI.BaseURL, "https://") {
			return fmt.Errorf("llm.openai.base_url must start with http:// or https://")
		}
		warnIfBaseURLLacksAPIPath(cfg, "kronk", cfg.LLM.OpenAI.BaseURL)
	case "local":
		if err := validateLocalLLM(cfg); err != nil {
			return err
		}
	case "vertexai":
		if err := validateVertexAILLM(cfg); err != nil {
			return err
		}
	default:
		return fmt.Errorf("llm.provider %q is not supported (only openai_passthrough, lmstudio, llamacpp, kronk, local, or vertexai)", cfg.LLM.Provider)
	}

	// The OpenAI-compatible providers share llm.openai.* — validate and
	// backfill the retry knobs once for all of them. local/vertexai don't use
	// this client, so they're excluded.
	switch cfg.LLM.Provider {
	case "openai_passthrough", "lmstudio", "llamacpp", "kronk":
		if err := validateOpenAIRetry(&cfg.LLM.OpenAI); err != nil {
			return err
		}
		warnIfDebugDumpErrors(cfg, cfg.LLM.OpenAI.DebugDumpErrors)
	}

	// Outside the switch above, deliberately: the inert half has to fire for
	// providers that never touch llm.openai at all, which is exactly where a
	// leftover flag hides.
	warnUpstreamRetentionAllowed(cfg)

	if err := validateTEE(cfg); err != nil {
		return err
	}

	if err := validateNFDConfig(&cfg.Zs.NFD); err != nil {
		return err
	}

	if err := validateImageLLM(cfg); err != nil {
		return err
	}

	if err := validateImageTools(cfg); err != nil {
		return err
	}

	cfg.diags = append(cfg.diags, warnProvenanceGate(&cfg.Zs, ProviderReportsModelSource(cfg.LLM.Provider))...)

	return nil
}

// GateDroppedModels returns the sorted ids of *configured* models the hard
// identity gate would drop from the advertised catalog — those that are neither
// image-route models (exempt) nor carry a checkable identity (a well-formed
// source or a frontier-whitelist match). Image models are exempt because a
// ComfyUI workflow has no single HF repo and isn't a frontier text LLM, so the
// gate's identity paths can't apply (mirrors the runtime exemption in
// Server.passesProvenanceGate). Computed independently of whether the gate is
// enabled so callers can report/test the would-drop set — warnProvenanceGate
// emits the startup WARN from it, and `zs-node doctor` reports it as a check.
//
// This answers the question from CONFIG ALONE, which is not the whole answer
// when llm.provider is a runtime that reports its own source
// (ProviderReportsModelSource): those models are rescued at advertise time by
// Server.resolveModelSource, so the set here is a superset of what actually
// gets dropped. Both callers soften their wording accordingly — see
// ProviderReportsModelSource for why this can't just consult the runner.
func GateDroppedModels(h *HayaiConfig) []string {
	var dropped []string
	for id, m := range h.Models {
		if m.Image != nil { // image-route models are exempt from the gate
			continue
		}
		if _, ok := provenance.Gate(id, m.Source); !ok {
			dropped = append(dropped, id)
		}
	}
	sort.Strings(dropped)
	return dropped
}

// warnProvenanceGate emits one-shot startup WARNs for configured models that
// the hard identity gate will drop from the advertised catalog — those with
// neither a well-formed source nor a frontier-whitelist match. It is a WARN,
// not a hard error: the chosen posture is "refuse to advertise the model", not
// "refuse to boot", so a node with some linked and some unlinked models still
// serves the linked ones. Image-route models are exempt (see GateDroppedModels).
// Covers only *configured* ids; any default_pricing upstream-discovered id that
// fails the gate is dropped at runtime (it has no config entry to carry a
// source, so the whitelist or a runner-reported source is its only path). The
// gate has no operator-facing off-switch (see ProvenanceConfig), so this only
// no-ops for a raw HayaiConfig{} built without Load (tests). See
// model_identity.md.
//
// Returns the notices rather than logging them — Load runs before the caller
// has a configured logger, see Config.diags.
//
// runnerSourced softens the wording for a provider that reports its own source
// (ProviderReportsModelSource). Load can't tell which of these ids the runner
// will actually rescue — that needs a live backend — so it stops asserting the
// outcome rather than asserting the wrong one.
func warnProvenanceGate(h *HayaiConfig, runnerSourced bool) []Diagnostic {
	if !h.Provenance.RequireProvenance() {
		return nil
	}
	dropped := GateDroppedModels(h)
	if len(dropped) == 0 {
		return nil
	}
	msg := "the model identity gate is on and these configured models declare no source and are not frontier-whitelisted — they will NOT be advertised or reservable. Add source: \"hf:org/model\" to each."
	if runnerSourced {
		msg = "the model identity gate is on and these configured models declare no source and are not frontier-whitelisted. " +
			"This provider reports a source per model, so any it names is advertised anyway — but a model it does not name is NOT advertised or reservable, " +
			"and the runner's native metadata endpoints may require an admin token. Declare source: \"hf:org/model\" on each to be certain."
	}
	return []Diagnostic{{
		Level: slog.LevelWarn,
		Msg:   msg,
		Attrs: []slog.Attr{
			slog.Any("models", dropped),
			slog.Int("count", len(dropped)),
		},
	}}
}

// ProviderReportsModelSource reports whether llm.provider is a runtime that
// hands the node a provenance source of its own, filling the gap for ids that
// carry no checkable identity (llm.DiscoveredModel.Source → the runner half of
// Server.resolveModelSource).
//
// It exists so the two CONFIG-only provenance reports — the startup WARN and
// `zs-node doctor`'s gate check — stop claiming a model "will NOT be advertised"
// when the runner is about to supply what config didn't. Neither caller can just
// ask the runner: Load runs before any backend call, and doctor's config section
// is deliberately offline. So they qualify the claim instead of resolving it.
func ProviderReportsModelSource(provider string) bool {
	return provider == "kronk"
}

// inferModelSources fills in an implicit HuggingFace source pointer for any
// configured text model that declares none but whose wire id is ALREADY a
// well-formed "org/model" pair — the common case where an operator names a
// served model exactly after its HF repo (e.g. an id
// "AEON-7/Gemma-4-26B-A4B-it-Uncensored-NVFP4"). Such a model would otherwise be
// dropped by the always-on provenance gate for lack of a source even though its
// own id IS the canonical identity. Inferring "hf:<id>" lets it pass the gate
// AND join the cross-operator grouping key (the parsed repo, ParseRef) — the
// whole point of the gate: two operators serving the same repo under different
// wire ids (e.g. "gemma" + source "hf:google/gemma-3-27b" on one, the bare id
// "google/gemma-3-27b" on the other) converge on one picker entry. Because it
// mutates ModelConfig.Source, the inferred value flows through SourceFor →
// advertisedModels → /v1/zs/details unchanged, so consumers group on it.
//
// Deliberately conservative:
//   - Only when Source is empty — an explicit source always wins (and may
//     legitimately differ from the id: a renamed / quantized / LM Studio key).
//   - Only for text models (Image == nil) — image-route models are gate-exempt
//     and map to no single HF repo, so a guessed source would be wrong.
//   - Skipped for frontier-whitelisted ids — the whitelist is their identity;
//     they need no source. This includes org-qualified closed-model spellings
//     ("x-ai/grok-4.5"), which provenance.Frontier now folds onto their bare
//     form, so they are canonicalized by the whitelist rather than mis-inferred
//     into a well-formed-but-nonexistent "hf:x-ai/grok-4.5".
//
// It is SYNTACTIC, not verified: like an explicitly declared source it is
// operator-ATTESTED, never proven — the gate is no-network (Tier-1), so it can't
// tell a real repo ("google/gemma-3-27b") from an HF-shaped id that isn't one (a
// closed model mis-prefixed as "google/gemini-2.5-pro"). Every inference is
// logged so a wrong guess is visible and correctable (declare source: to
// override, or fix the id). Runs from Load() only — a raw HayaiConfig{} built
// without Load is unaffected, consistent with the gate itself.
//
// Returns the notice rather than logging it — Load runs before the caller has a
// configured logger, see Config.diags.
func inferModelSources(h *HayaiConfig) []Diagnostic {
	var inferred []string
	for id, m := range h.Models {
		// An explicit source always wins; image models are gate-exempt and map
		// to no single HF repo, so never guess one for them.
		if m.Source != "" || m.Image != nil {
			continue
		}
		// A frontier-whitelisted id is its own identity — don't attach a bogus
		// hf: repo. This also catches an org-QUALIFIED closed-model spelling
		// ("x-ai/grok-4.5", "google/gemini-3.1-pro"): provenance.Frontier folds a
		// known-vendor org prefix onto its bare form, so such an id — which IS
		// org/model-shaped and would otherwise infer a well-formed-but-nonexistent
		// "hf:x-ai/grok-4.5" (fails the gate OPEN and fragments it from the bare
		// "grok-4.5") — is left sourceless and canonicalized by the whitelist at
		// advertise time instead.
		if _, whitelisted := provenance.Frontier(id); whitelisted {
			continue
		}
		// Only ids that are ALREADY a clean org/model pair become "hf:<id>".
		src := provenance.RefPrefix + id
		if !provenance.IsWellFormedRef(src) {
			continue
		}
		m.Source = src
		h.Models[id] = m
		if h.inferredSources == nil {
			h.inferredSources = map[string]bool{}
		}
		// Recorded, not just logged: a runner that reports its own source has to
		// be able to outrank the guess at advertise time (SourceIsInferred).
		h.inferredSources[id] = true
		inferred = append(inferred, id)
	}
	if len(inferred) == 0 {
		return nil
	}
	sort.Strings(inferred)
	return []Diagnostic{{
		Level: slog.LevelInfo,
		Msg:   "inferred an implicit HuggingFace source (\"hf:<id>\") from the org/model-shaped wire id for these models that declared none — they now pass the identity gate and group by that repo across operators. Declare source: explicitly to override the guess or silence this.",
		Attrs: []slog.Attr{
			slog.Any("models", inferred),
			slog.Int("count", len(inferred)),
		},
	}}
}

// applyFrontierHFSources advertises a real HuggingFace source for whitelisted
// models whose weights are also public on HF (provenance.FrontierRepo — GLM
// open-weights today). Without this, a hosted-API spelling like z.ai's "glm-5.2"
// stays sourceless (its whitelist entry is a vendor id, not the HF repo) and
// never clusters with a self-hosted / passthrough operator advertising the same
// "zai-org/GLM-5.2" repo. Setting m.Source lets it flow through SourceFor →
// advertisedModels unchanged, so the fix needs no advertise-seam special-casing.
//
// The companion of inferModelSources (which handles the org/model-shaped,
// non-whitelisted case): this handles the whitelisted-with-public-repo case that
// inferModelSources deliberately skips. Same guards — an explicit source wins,
// image models are exempt — and Load-only, so a raw HayaiConfig{} is unaffected.
// Fully-closed frontier ids (gpt/claude/gemini/grok) have no FrontierRepo entry
// and stay sourceless.
//
// Returns the notice rather than logging it — Load runs before the caller has a
// configured logger, see Config.diags.
func applyFrontierHFSources(h *HayaiConfig) []Diagnostic {
	var applied []string
	for id, m := range h.Models {
		if m.Source != "" || m.Image != nil {
			continue
		}
		repo, ok := provenance.FrontierRepo(id)
		if !ok {
			continue
		}
		m.Source = provenance.RefPrefix + repo
		h.Models[id] = m
		applied = append(applied, id)
	}
	if len(applied) == 0 {
		return nil
	}
	sort.Strings(applied)
	return []Diagnostic{{
		Level: slog.LevelInfo,
		Msg:   "advertised the public HuggingFace repo as the source for these frontier-whitelisted open-weights models — a hosted-API spelling now clusters with self-hosted / passthrough operators serving the same repo. Declare source: explicitly to override.",
		Attrs: []slog.Attr{
			slog.Any("models", applied),
			slog.Int("count", len(applied)),
		},
	}}
}

// warnIfBaseURLLacksAPIPath emits a one-shot startup WARN when an
// OpenAI-compatible upstream's base_url lacks a path component (no /v1 or
// equivalent). The new convention is that base_url is the API root and
// bare endpoint paths get appended; a bare host like
// "https://api.openai.com" will resolve to "https://api.openai.com/chat/completions"
// which 404s and flips the HealthMonitor to "unavailable" with no obvious
// breadcrumb back to the misconfigured field. This warning is the
// breadcrumb. Logs once at startup; removable in a release or two once
// operators have migrated.
// warnReserveEnforcementOff emits a loud startup WARN when the node settles
// real escrow (production mode) but the inference-time input-budget check has
// been explicitly disabled (it defaults ON). In that state the node sizes
// max_price from the caller's realistic input_count but does NOT reconcile it
// against the actual prompt, so a payer who under-declares input_count can get
// the operator to serve a large prompt while only a small max_price is
// collectible — the operator-side protection the pre-realistic-reserve node
// had unconditionally. Disabling it is legitimate for a trusted single-user
// node or to run monitor mode (observe zs_reserve_input_budget_over_total),
// but it must not be silent. Skipped for relay-only / escrow-disabled nodes,
// which never settle.
func warnReserveEnforcementOff(cfg *Config) {
	if cfg.Zs.Reserve.EnforceInputBudget {
		return
	}
	if cfg.Zs.RelayOnly || cfg.Zs.EscrowAppID == 0 {
		return
	}
	cfg.diag(slog.LevelWarn, "zs.reserve.enforce_input_budget is OFF (it defaults ON) — the node sizes max_price from the caller's input_count but does not reconcile it against the actual prompt at inference time, so a payer that under-declares input_count can be under-billed. This is fine for a trusted single-user node or to observe the zs_reserve_input_budget_over_total metric first; otherwise set zs.reserve.enforce_input_budget: true (or unset NODE_ZS_RESERVE_ENFORCE_INPUT_BUDGET) to restore the protection.")
}

// warnUnroutableOutputCap flags a model whose declared max_output_tokens is at
// or above its context_window. A reservation covers input + output, so the fit
// check every caller runs becomes input + window <= window — false for any
// non-empty prompt — and the node's own reserve gate refuses max_output >=
// context_window as well. The model loads and is advertised, but is never
// selected and could not be reserved if it were.
//
// A WARN and not a hard config error on purpose: a node already running in this
// state should say so loudly on the next restart, not refuse to come back up in
// the middle of whatever prompted the restart. `zs-node doctor` fails on it, and
// `zs-node init` will not emit it.
func warnUnroutableOutputCap(cfg *Config) {
	for id, m := range cfg.Zs.Models {
		if m.Context == nil || m.Context.MaxOutputTokens == 0 || m.Context.ContextWindow == 0 {
			continue
		}
		if m.Context.MaxOutputTokens >= m.Context.ContextWindow {
			cfg.diag(slog.LevelWarn, fmt.Sprintf(
				"zs.models[%q].context.max_output_tokens (%d) is at or above context_window (%d) — a reservation covers input+output, so no request with a non-empty prompt can fit and this node will never be selected for that model. Lower it (a quarter of the window is a good starting point) or remove it.",
				id, m.Context.MaxOutputTokens, m.Context.ContextWindow))
		}
	}
}

// warnSigningBalanceBelowRoutingFloor flags a signing-balance setup under which
// the operator learns the node has stopped receiving inference traffic only
// after it has. Proxies and clients skip a node whose signing account is below
// selection.MinSignerSpendableMicroAlgos, so two settings are late:
//
//   - a WARN threshold at or below that floor — the monitor compares both with
//     strict `<`, so a threshold equal to the floor fires on the same poll as
//     the routing-floor ERROR, not before it. The old example config shipped
//     `warn_below_algos: 5`, so that is the value upgrading operators carry.
//   - poll_interval 0, which turns off both the WARN and the ERROR.
//
// Notices, not errors: both settings are legal, just late. warn_below_algos 0
// (WARN disabled) is a deliberate choice and stays quiet, and a relay-only node
// is never a routing target, so it gets neither notice.
//
// Each rail reads its own threshold. The other rail's carries a default, so
// only a value other than that default (or 0, which a config built without
// the defaults holds) draws a notice that it does nothing. A node serving
// both rails reads both, so it draws neither.
func warnSigningBalanceBelowRoutingFloor(cfg *Config) {
	sb := cfg.Zs.SigningBalance
	bothRails := cfg.Rails.Solana != nil || cfg.railView
	knob, coin := "warn_below_algos", "ALGO"
	warn, floor, scale, set, def := sb.WarnBelowMicroAlgos(), selection.MinSignerSpendableMicroAlgos, 1e6, sb.WarnBelowAlgos, float64(defaultWarnBelowAlgos)
	if cfg.Chain.Solana() {
		knob, coin = "warn_below_sol", "SOL"
		warn, floor, scale, set, def = sb.WarnBelowLamports(), selection.MinSignerSpendableLamports, 1e9, sb.WarnBelowSOL, defaultWarnBelowSOL
		if !bothRails && sb.WarnBelowAlgos != 0 && sb.WarnBelowAlgos != defaultWarnBelowAlgos {
			cfg.diag(slog.LevelWarn, "zs.signing_balance.warn_below_algos is the Algorand rail's and does nothing on Solana; set zs.signing_balance.warn_below_sol")
		}
	} else if !bothRails && sb.WarnBelowSOL != 0 && sb.WarnBelowSOL != defaultWarnBelowSOL {
		cfg.diag(slog.LevelWarn, "zs.signing_balance.warn_below_sol is the Solana rail's and does nothing on Algorand; set zs.signing_balance.warn_below_algos")
	}
	if cfg.Zs.RelayOnly {
		return
	}
	floorCoins := float64(floor) / scale
	if sb.PollInterval <= 0 {
		cfg.diag(slog.LevelWarn, fmt.Sprintf(
			"zs.signing_balance.poll_interval is 0, which turns off the signing-balance monitor: neither the low-balance WARN nor the routing-floor ERROR can fire, so the node will not tell you when its signing account drops below the %v %s spendable floor under which proxies and clients stop sending it inference requests. Set it (the default is 5m) unless you watch the signing account some other way.",
			floorCoins, coin))
		return
	}
	// Compared in base units, after the same truncation the monitor applies,
	// so this check and the runtime agree exactly at the floor.
	if warn > 0 && warn <= floor {
		cfg.diag(slog.LevelWarn, fmt.Sprintf(
			"zs.signing_balance.%s (%v) is at or below the %v %s spendable floor under which proxies and clients stop sending inference requests to this node — the low-balance WARN would fire only once traffic has already stopped. Raise it above %v (the default is %v).",
			knob, set, floorCoins, coin, floorCoins, def))
	}
}

func warnIfBaseURLLacksAPIPath(cfg *Config, provider, baseURL string) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return
	}
	if u.Path != "" && u.Path != "/" {
		return
	}
	cfg.diag(slog.LevelWarn, "llm.openai.base_url has no path segment — upstream calls will go to /chat/completions etc. directly, which most providers root at /v1. Add the version segment to base_url (e.g. https://api.openai.com/v1) unless the upstream's API root is genuinely at the host root.",
		slog.String("provider", provider),
		slog.String("base_url", baseURL))
}

// warnIfDebugDumpErrors emits a one-shot startup WARN when the DEV-ONLY
// upstream-error dump is enabled. The dump writes decrypted prompt and
// response content to stderr, so this is a deliberate, loud breadcrumb that
// the node is running with the non-retention invariant bypassed — never the
// production posture. validateTEE separately makes it a hard error under
// tee.mode != none.
func warnIfDebugDumpErrors(cfg *Config, on bool) {
	if !on {
		return
	}
	cfg.diag(slog.LevelWarn, "llm.openai.debug_dump_errors is ENABLED — on any upstream non-2xx the node will write the decrypted request body AND the upstream error response (prompt + completion content) to STDERR. This intentionally bypasses the node's prompt/response non-retention invariant. Use only for local debugging; never enable in production.")
}

// warnUpstreamRetentionAllowed reports the `allow_upstream_retention` opt-out on
// both routes — loudly where it is live, quietly where it is inert.
//
// The live warning names FOUR consequences and not one, because the key's name
// covers only the first and an operator who reads it as "ZDR off" has three
// surprises coming. The training half in particular is a separate OpenRouter
// control that ships permissive, so releasing the pin re-enables free endpoints
// that train on request data. TestWarnUpstreamRetentionAllowed pins the word
// "train" for that reason: the sentence is one copy-edit from vanishing and
// nothing else would fail.
//
// The inert warning mirrors checkDeclaredRetention's "has no effect here" — a
// flag on a non-OpenRouter base_url, or on a route that never reaches the openai
// block, is almost always a leftover from a base_url the config no longer points
// at, and silence there reads as "it worked".
func warnUpstreamRetentionAllowed(cfg *Config) {
	for _, r := range []struct {
		key     string
		set     bool
		live    bool
		surface string
	}{
		{"llm.allow_upstream_retention", cfg.LLM.AllowUpstreamRetention, cfg.LLM.PermitsUpstreamRetention(), "text"},
		{"image_llm.allow_upstream_retention", cfg.ImageLLM.AllowUpstreamRetention, cfg.ImageLLM.PermitsUpstreamRetention(), "image"},
	} {
		if !r.set {
			continue
		}
		if !r.live {
			cfg.diag(slog.LevelWarn, r.key+" is set but has no effect — this route's base_url is not OpenRouter (or the route does not use the openai block at all), and there is no privacy pin to release. It is usually a leftover from a previous base_url; remove it.")
			continue
		}
		cfg.diag(slog.LevelWarn, r.key+" is ENABLED — the node no longer pins provider.zdr or provider.data_collection on "+r.surface+" requests to OpenRouter. Four consequences: (1) zero data retention is no longer required, so a retaining endpoint can serve your payers' prompts; (2) data_collection is no longer denied, so OpenRouter's Data Training settings govern again — they ship with free endpoints that TRAIN on request data switched ON; (3) this route advertises no upstream_enforced retention tier, so payers see no guarantee from it; (4) both keys become caller-writable, since a client talking straight to this node does not strip them.")
	}
}

// validateRelayOnly enforces the relay-only invariants: a node that only
// forwards transport-privacy relay traffic serves no inference of its
// own, so both backends must be off and no models may be declared. It
// still requires a non-zero escrow_app_id because the relay directory
// and the operator-record load both read the ZeroSignalEscrow contract — a
// relay with no on-chain operator record is undiscoverable and can't
// resolve forwarding targets.
func validateRelayOnly(cfg *Config) error {
	if cfg.LLM.Provider != "" {
		return fmt.Errorf("zs.relay_only is set but llm.provider is %q — a relay-only node serves no inference; clear llm.provider or unset relay_only", cfg.LLM.Provider)
	}
	if cfg.ImageLLM.Provider != "" {
		return fmt.Errorf("zs.relay_only is set but image_llm.provider is %q — a relay-only node serves no inference; clear image_llm.provider or unset relay_only", cfg.ImageLLM.Provider)
	}
	if len(cfg.Zs.Models) > 0 {
		return fmt.Errorf("zs.relay_only is set but %d zs.models are declared — a relay-only node advertises no models; remove the model entries or unset relay_only", len(cfg.Zs.Models))
	}
	// A Solana relay reads the program named by the chain block instead.
	if !cfg.Chain.Solana() && cfg.Zs.EscrowAppID == 0 {
		return fmt.Errorf("zs.relay_only requires a non-zero zs.escrow_app_id — the relay directory and operator-record load both read the ZeroSignalEscrow contract")
	}
	return nil
}

// validateImageLLM enforces image-backend invariants. Empty
// ImageLLM.Provider is the "no image backend" mode and is allowed only
// when no per-model `image:` blocks exist. A declared provider must be
// configured (BaseURL etc.) and every per-model image block must point
// at the same backend with all required fields populated.
func validateImageLLM(cfg *Config) error {
	imageModels := cfg.Zs.ImageModelIDs()

	if cfg.ImageLLM.Provider == "" {
		if len(imageModels) > 0 {
			return fmt.Errorf("zs.models[%q].image is set but image_llm.provider is not — set image_llm.provider (e.g. comfyui) or remove the per-model image blocks", imageModels[0])
		}
		return nil
	}

	switch cfg.ImageLLM.Provider {
	case ImageBackendComfyUI:
		// BaseURL default lives in defaults() so partial YAML overrides
		// compose normally. An operator who explicitly sets it to empty
		// is asking for the failure — don't silently rewrite.
		if cfg.ImageLLM.ComfyUI.BaseURL == "" {
			return fmt.Errorf("image_llm.comfyui.base_url is empty; defaults to http://127.0.0.1:8000 — remove the override or set a valid URL")
		}
		if !strings.HasPrefix(cfg.ImageLLM.ComfyUI.BaseURL, "http://") && !strings.HasPrefix(cfg.ImageLLM.ComfyUI.BaseURL, "https://") {
			return fmt.Errorf("image_llm.comfyui.base_url must start with http:// or https:// (got %q)", cfg.ImageLLM.ComfyUI.BaseURL)
		}
		// data_dir is optional; when set it must be absolute (a relative
		// path would resolve against the node's CWD, never the operator's
		// intent). Existence is checked at delete time, not startup, so a
		// not-yet-mounted shared volume doesn't block boot — cleanup just
		// no-ops with a warning until the path appears.
		if cfg.ImageLLM.ComfyUI.DataDir != "" && !filepath.IsAbs(cfg.ImageLLM.ComfyUI.DataDir) {
			return fmt.Errorf("image_llm.comfyui.data_dir must be an absolute path (got %q)", cfg.ImageLLM.ComfyUI.DataDir)
		}
	case ImageBackendComfyUICloud:
		if cfg.ImageLLM.ComfyUICloud.BaseURL == "" {
			return fmt.Errorf("image_llm.comfyui_cloud.base_url is empty; defaults to https://cloud.comfy.org/api — remove the override or set a valid URL")
		}
		if !strings.HasPrefix(cfg.ImageLLM.ComfyUICloud.BaseURL, "https://") {
			return fmt.Errorf("image_llm.comfyui_cloud.base_url must start with https:// (got %q)", cfg.ImageLLM.ComfyUICloud.BaseURL)
		}
		if cfg.ImageLLM.ComfyUICloud.APIKey == "" {
			return fmt.Errorf("image_llm.comfyui_cloud requires an API key — set NODE_LLM_COMFYUI_CLOUD_API_KEY")
		}
	case ImageBackendOpenAIPassthrough:
		if cfg.ImageLLM.OpenAI.BaseURL == "" {
			return fmt.Errorf("image_llm.openai.base_url is required for the openai_passthrough image backend (e.g. https://api.x.ai/v1)")
		}
		if !strings.HasPrefix(cfg.ImageLLM.OpenAI.BaseURL, "http://") && !strings.HasPrefix(cfg.ImageLLM.OpenAI.BaseURL, "https://") {
			return fmt.Errorf("image_llm.openai.base_url must start with http:// or https:// (got %q)", cfg.ImageLLM.OpenAI.BaseURL)
		}
		if cfg.ImageLLM.OpenAI.APIKey == "" {
			return fmt.Errorf("image_llm.openai.api_key is required (set in config or via NODE_IMAGE_LLM_OPENAI_API_KEY)")
		}
	default:
		return fmt.Errorf("image_llm.provider %q is not supported (want %q, %q, or %q)", cfg.ImageLLM.Provider, ImageBackendComfyUI, ImageBackendComfyUICloud, ImageBackendOpenAIPassthrough)
	}

	for _, id := range imageModels {
		m := cfg.Zs.Models[id]
		img := m.Image
		if img.Backend != cfg.ImageLLM.Provider {
			return fmt.Errorf("zs.models[%q].image.backend %q does not match image_llm.provider %q", id, img.Backend, cfg.ImageLLM.Provider)
		}
		if img.MaxN < 0 {
			return fmt.Errorf("zs.models[%q].image.max_n must be >= 0 (0 = no clamp); got %d", id, img.MaxN)
		}
		// Validate the optional size caps parse (a bad value would silently
		// mis-clamp every request). Quality stays lenient — an unknown tier
		// resolves to standard (imageprice.QualityMult), matching the tool.
		if img.MaxSize != "" {
			if _, ok := imageprice.NormalizeSize(img.MaxSize); !ok {
				return fmt.Errorf("zs.models[%q].image.max_size %q is not a valid size (e.g. \"2048x2048\", \"2k\", \"16:9\")", id, img.MaxSize)
			}
		}
		if img.DefaultSize != "" {
			if _, ok := imageprice.NormalizeSize(img.DefaultSize); !ok {
				return fmt.Errorf("zs.models[%q].image.default_size %q is not a valid size (e.g. \"2048x2048\", \"2k\")", id, img.DefaultSize)
			}
		}
		// openai_passthrough forwards to an upstream OpenAI-compatible image API
		// (e.g. xAI) — no workflow templates, no sampler defaults. The generation
		// route is served iff image_rate is set; the edit route iff
		// image_edit_rate is set (mirrors UsesRate/UsesEditRate). Validate and
		// skip the ComfyUI-template/defaults machinery below.
		if img.Backend == ImageBackendOpenAIPassthrough {
			if img.ComfyUI != nil || img.ComfyUICloud != nil {
				return fmt.Errorf("zs.models[%q].image.backend is openai_passthrough but a comfyui/comfyui_cloud block is set — remove it", id)
			}
			if img.Rate != nil && *img.Rate < 0 {
				return fmt.Errorf("zs.models[%q].image.image_rate must be >= 0", id)
			}
			if img.EditRate != nil && *img.EditRate < 0 {
				return fmt.Errorf("zs.models[%q].image.image_edit_rate must be >= 0", id)
			}
			if !img.UsesRate() && !img.UsesEditRate() {
				return fmt.Errorf("zs.models[%q].image requires image_rate (generation) and/or image_edit_rate (edit) for the openai_passthrough backend", id)
			}
			continue
		}
		var (
			genPath, genInternal   string
			editPath, editInternal string
		)
		switch img.Backend {
		case ImageBackendComfyUI:
			if img.ComfyUI == nil {
				return fmt.Errorf("zs.models[%q].image.comfyui is required (set template_path/template_internal or edit_template_path/edit_template_internal)", id)
			}
			if img.ComfyUICloud != nil {
				return fmt.Errorf("zs.models[%q] has both image.comfyui and image.comfyui_cloud — set only the block matching image_llm.provider", id)
			}
			genPath, genInternal = img.ComfyUI.TemplatePath, img.ComfyUI.TemplateInternal
			editPath, editInternal = img.ComfyUI.EditTemplatePath, img.ComfyUI.EditTemplateInternal
		case ImageBackendComfyUICloud:
			if img.ComfyUICloud == nil {
				return fmt.Errorf("zs.models[%q].image.comfyui_cloud is required (set template_path/template_internal or edit_template_path/edit_template_internal)", id)
			}
			if img.ComfyUI != nil {
				return fmt.Errorf("zs.models[%q] has both image.comfyui and image.comfyui_cloud — set only the block matching image_llm.provider", id)
			}
			genPath, genInternal = img.ComfyUICloud.TemplatePath, img.ComfyUICloud.TemplateInternal
			editPath, editInternal = img.ComfyUICloud.EditTemplatePath, img.ComfyUICloud.EditTemplateInternal
		}
		hasGen := genPath != "" || genInternal != ""
		hasEdit := editPath != "" || editInternal != ""
		if !hasGen && !hasEdit {
			return fmt.Errorf("zs.models[%q].image.%s requires at least one of template_path/template_internal (generation) or edit_template_path/edit_template_internal (edit)",
				id, img.Backend)
		}
		// Gen-route billing: image_rate (microUSDC, size-aware) is REQUIRED when a
		// gen template exists (0 = a deliberately free route), and must be absent
		// when there is no gen template. edit_* billing (image_edit_rate required
		// when an edit template exists) is enforced inside validateComfyUIEditTemplateFields.
		if img.Rate != nil && *img.Rate < 0 {
			return fmt.Errorf("zs.models[%q].image.image_rate must be >= 0", id)
		}
		if img.EditRate != nil && *img.EditRate < 0 {
			return fmt.Errorf("zs.models[%q].image.image_edit_rate must be >= 0", id)
		}
		switch {
		case hasGen && !img.UsesRate():
			return fmt.Errorf("zs.models[%q].image requires image_rate (USD per 1024x1024-standard image; 0 = free) when a generation template is declared", id)
		case !hasGen && img.UsesRate():
			return fmt.Errorf("zs.models[%q].image sets image_rate but no generation template is declared (image.%s has only edit_template_*) -- drop it or add a generation template", id, img.Backend)
		}
		// Width/Height apply only when a gen template is declared — edit
		// templates derive output dimensions from the uploaded input
		// image and do not consume defaults.{width,height}.
		//
		// Steps/CFG: gen path reads Defaults.{Steps,CFG} verbatim and has
		// no override surface, so require them when hasGen. The edit path
		// resolves them via EditDefaults field-by-field override (zero
		// inherits — see comfyui.resolveEditDefaults), so an edit-only
		// model satisfies the requirement via either Defaults or
		// EditDefaults.
		if hasGen {
			if img.Defaults.Width <= 0 || img.Defaults.Height <= 0 {
				return fmt.Errorf("zs.models[%q].image.defaults.{width,height} must be > 0 when a generation template is declared", id)
			}
			if img.Defaults.Steps <= 0 {
				return fmt.Errorf("zs.models[%q].image.defaults.steps must be > 0", id)
			}
			if img.Defaults.CFG <= 0 {
				return fmt.Errorf("zs.models[%q].image.defaults.cfg must be > 0", id)
			}
		} else {
			effSteps := img.Defaults.Steps
			if img.EditDefaults != nil && img.EditDefaults.Steps > 0 {
				effSteps = img.EditDefaults.Steps
			}
			effCFG := img.Defaults.CFG
			if img.EditDefaults != nil && img.EditDefaults.CFG > 0 {
				effCFG = img.EditDefaults.CFG
			}
			if effSteps <= 0 {
				return fmt.Errorf("zs.models[%q].image edit path needs steps > 0 — set image.defaults.steps or image.edit_defaults.steps", id)
			}
			if effCFG <= 0 {
				return fmt.Errorf("zs.models[%q].image edit path needs cfg > 0 — set image.defaults.cfg or image.edit_defaults.cfg", id)
			}
		}
		if img.EditDefaults != nil {
			// edit_defaults overrides defaults field-by-field; only set
			// fields must be > 0 (negative is always an operator error,
			// zero means "inherit from defaults").
			if img.EditDefaults.Width < 0 || img.EditDefaults.Height < 0 || img.EditDefaults.Steps < 0 || img.EditDefaults.CFG < 0 {
				return fmt.Errorf("zs.models[%q].image.edit_defaults: negative values are not permitted (use 0 to inherit from image.defaults)", id)
			}
		}
		if hasGen {
			if err := validateComfyUITemplateFields(id, img.Backend, genPath, genInternal); err != nil {
				return err
			}
		}
		if err := validateComfyUIEditTemplateFields(id, img.Backend, editPath, editInternal, img.UsesEditRate()); err != nil {
			return err
		}
	}

	return nil
}

// servesGen reports whether this image model serves the generation route.
// For the ComfyUI backends that means a generation template is declared; for
// openai_passthrough it means image_rate is set (there is no template).
func (c *ImageConfig) servesGen() bool {
	if c.Backend == ImageBackendOpenAIPassthrough {
		return c.UsesRate()
	}
	return c.hasGenTemplate()
}

// servesEdit is the edit-route sibling of servesGen.
func (c *ImageConfig) servesEdit() bool {
	if c.Backend == ImageBackendOpenAIPassthrough {
		return c.UsesEditRate()
	}
	return c.hasEditTemplate()
}

// hasGenTemplate reports whether this image model declares a generation
// template for its configured backend.
func (c *ImageConfig) hasGenTemplate() bool {
	switch c.Backend {
	case ImageBackendComfyUI:
		return c.ComfyUI != nil && (c.ComfyUI.TemplatePath != "" || c.ComfyUI.TemplateInternal != "")
	case ImageBackendComfyUICloud:
		return c.ComfyUICloud != nil && (c.ComfyUICloud.TemplatePath != "" || c.ComfyUICloud.TemplateInternal != "")
	}
	return false
}

// hasEditTemplate reports whether this image model declares an edit
// template for its configured backend.
func (c *ImageConfig) hasEditTemplate() bool {
	switch c.Backend {
	case ImageBackendComfyUI:
		return c.ComfyUI != nil && (c.ComfyUI.EditTemplatePath != "" || c.ComfyUI.EditTemplateInternal != "")
	case ImageBackendComfyUICloud:
		return c.ComfyUICloud != nil && (c.ComfyUICloud.EditTemplatePath != "" || c.ComfyUICloud.EditTemplateInternal != "")
	}
	return false
}

// validateImageTools enforces the image-tool config invariants: a
// chat model that offers zs_image_generation / zs_image_edit must
// (a) not also be an image-route model, (b) have an image backend to
// dispatch into, and (c) reference an existing image model that actually
// serves the matching surface, with a positive image_rate.
func validateImageTools(cfg *Config) error {
	// Iterate ids in sorted order so a multi-error config reports the
	// same offending model deterministically across runs.
	ids := make([]string, 0, len(cfg.Zs.Models))
	for id := range cfg.Zs.Models {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		m := cfg.Zs.Models[id]
		if m.ImageTools == nil {
			continue
		}
		it := m.ImageTools
		// Stamp the edit marker once, here, for both sub-tools — including
		// disabled ones, so enabling later can't miss it. It must be set at
		// load and never per-request: ImageToolConfigFor hands the same pointer
		// to concurrent requests, so writing it there would be a data race.
		if it.Edit != nil {
			it.Edit.IsEdit = true
		}
		if it.Generation != nil {
			it.Generation.IsEdit = false
		}
		genOn := it.Generation.IsEnabled()
		editOn := it.Edit.IsEnabled()
		if !genOn && !editOn {
			// Declared but neither sub-tool enabled — nothing advertised,
			// nothing to validate.
			continue
		}
		// A model id is chat XOR image-route.
		if m.Image != nil {
			return fmt.Errorf("zs.models[%q] declares both image (dedicated image-route model) and image_tools (chat model offering image tools) — a model id is one or the other; declare separate ids", id)
		}
		// Image tools need an image backend to dispatch into.
		if cfg.ImageLLM.Provider == "" {
			return fmt.Errorf("zs.models[%q].image_tools requires an image backend — set image_llm.provider (e.g. comfyui) and declare the referenced image model(s)", id)
		}
		if genOn {
			if err := validateImageToolRef(cfg, id, "generation", it.Generation, false); err != nil {
				return err
			}
		}
		if editOn {
			if err := validateImageToolRef(cfg, id, "edit", it.Edit, true); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateImageToolRef checks one enabled image-tool sub-config: image_rate,
// max_n, and that Model names a real image model serving the right
// surface (generation vs edit).
func validateImageToolRef(cfg *Config, chatID, kind string, tc *ImageToolConfig, edit bool) error {
	// Billing basis: image_rate (microUSDC, size-aware) is REQUIRED and must be
	// > 0 — there is no free image tool, so a positive rate is what makes the
	// advertised per-image cap a real reserve bound.
	if !tc.HasRate() {
		return fmt.Errorf("zs.models[%q].image_tools.%s requires image_rate (USD per 1024x1024-standard image) when enabled", chatID, kind)
	}
	if *tc.Rate <= 0 {
		return fmt.Errorf("zs.models[%q].image_tools.%s.image_rate must be > 0 (no free image tools)", chatID, kind)
	}
	if tc.MaxN < 0 {
		return fmt.Errorf("zs.models[%q].image_tools.%s.max_n must be >= 0 (0 = inherit the image model's max_n); got %d", chatID, kind, tc.MaxN)
	}
	if tc.MaxSize != "" {
		if _, ok := imageprice.NormalizeSize(tc.MaxSize); !ok {
			return fmt.Errorf("zs.models[%q].image_tools.%s.max_size %q is not a valid size (e.g. \"2048x2048\", \"2k\")", chatID, kind, tc.MaxSize)
		}
	}
	if tc.DefaultSize != "" {
		if _, ok := imageprice.NormalizeSize(tc.DefaultSize); !ok {
			return fmt.Errorf("zs.models[%q].image_tools.%s.default_size %q is not a valid size (e.g. \"2048x2048\", \"2k\")", chatID, kind, tc.DefaultSize)
		}
	}
	if tc.Model == "" {
		return fmt.Errorf("zs.models[%q].image_tools.%s.model is required — the id of a configured image model (one with an `image:` block) to dispatch into", chatID, kind)
	}
	ref, ok := cfg.Zs.Models[tc.Model]
	if !ok || ref.Image == nil {
		return fmt.Errorf("zs.models[%q].image_tools.%s.model %q does not name a configured image model (a model with an `image:` block)", chatID, kind, tc.Model)
	}
	// Apply the documented "max_n: 0 ⇒ inherit the referenced image model's
	// max_n" here, once, while the referenced model is already in hand. See
	// EffectiveMaxN for why dispatch must not re-derive this per request.
	tc.InheritedMaxN = ref.Image.MaxN
	if edit {
		if !ref.Image.servesEdit() {
			return fmt.Errorf("zs.models[%q].image_tools.edit.model %q does not serve edits — set an edit template (image.edit_template_path/internal) for comfyui, or image_edit_rate for openai_passthrough", chatID, tc.Model)
		}
		// zs_image_edit exposes no quality argument and always renders the
		// standard tier, so these knobs bill nothing. WARN rather than reject:
		// they are inert, not dangerous, and existing configs carry them.
		// (They used to inflate the reserve — CapMicroUSDC now ignores them.)
		if tc.MaxQuality != "" || tc.DefaultQuality != "" {
			slog.Warn("image_tools.edit quality knobs are ignored — the edit tool has no quality argument and always renders the standard tier; remove them",
				slog.String("model", chatID),
				slog.String("max_quality", tc.MaxQuality),
				slog.String("default_quality", tc.DefaultQuality))
		}
	} else if !ref.Image.servesGen() {
		return fmt.Errorf("zs.models[%q].image_tools.generation.model %q does not serve generation — set a generation template (image.template_path/internal) for comfyui, or image_rate for openai_passthrough", chatID, tc.Model)
	}
	return nil
}

// validateComfyUIEditTemplateFields enforces the XOR rule for the OPTIONAL
// edit_template_{path,internal} pair plus the paired edit-route billing.
// Unlike the generation pair, "neither set" is valid (means this model
// doesn't serve /v1/images/edits). When either template field is set,
// edit billing (image_edit_rate) must be configured; when edit billing is set
// without an edit template, the operator has made a no-op declaration and we
// reject so the misconfiguration is loud at startup. hasEditBilling =
// (image_edit_rate set).
func validateComfyUIEditTemplateFields(modelID, block, path, internal string, hasEditBilling bool) error {
	hasTemplate := path != "" || internal != ""
	switch {
	case !hasTemplate && !hasEditBilling:
		return nil
	case !hasTemplate && hasEditBilling:
		return fmt.Errorf("zs.models[%q].image.image_edit_rate is set but image.%s has no edit_template_path or edit_template_internal -- declare the edit workflow or drop the edit billing", modelID, block)
	case hasTemplate && !hasEditBilling:
		return fmt.Errorf("zs.models[%q].image.%s declares an edit template but no edit billing -- set image_edit_rate", modelID, block)
	case path != "" && internal != "":
		return fmt.Errorf("zs.models[%q].image.%s has both edit_template_path and edit_template_internal — set exactly one", modelID, block)
	case internal != "":
		if !builtin.Has(internal) {
			return fmt.Errorf("zs.models[%q].image.%s.edit_template_internal %q is not a built-in workflow (available: %s)",
				modelID, block, internal, strings.Join(builtin.Names(), ", "))
		}
	default:
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("zs.models[%q].image.%s.edit_template_path: %w", modelID, block, err)
		}
		if info.IsDir() {
			return fmt.Errorf("zs.models[%q].image.%s.edit_template_path is a directory, want a file", modelID, block)
		}
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("zs.models[%q].image.%s.edit_template_path: %w", modelID, block, err)
		}
		_ = f.Close()
	}
	return nil
}

// validateComfyUITemplateFields enforces the XOR rule between template_path
// (filesystem) and template_internal (a built-in workflow embedded in
// internal/llm/comfyui/builtin/). modelID is the model key, block is
// "comfyui" or "comfyui_cloud" so error messages name the right YAML path.
func validateComfyUITemplateFields(modelID, block, path, internal string) error {
	switch {
	case path == "" && internal == "":
		return fmt.Errorf("zs.models[%q].image.%s requires either template_path or template_internal (built-ins: %s)",
			modelID, block, strings.Join(builtin.Names(), ", "))
	case path != "" && internal != "":
		return fmt.Errorf("zs.models[%q].image.%s has both template_path and template_internal — set exactly one",
			modelID, block)
	case internal != "":
		if !builtin.Has(internal) {
			return fmt.Errorf("zs.models[%q].image.%s.template_internal %q is not a built-in workflow (available: %s)",
				modelID, block, internal, strings.Join(builtin.Names(), ", "))
		}
	default:
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("zs.models[%q].image.%s.template_path: %w", modelID, block, err)
		}
		if info.IsDir() {
			return fmt.Errorf("zs.models[%q].image.%s.template_path is a directory, want a file", modelID, block)
		}
		// Confirm readability now (mode bits, ACL, etc.) — buildImageProvider
		// does os.ReadFile on the same path much later; surfacing the failure
		// here keeps all template-config errors at validation time.
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("zs.models[%q].image.%s.template_path: %w", modelID, block, err)
		}
		_ = f.Close()
	}
	return nil
}

// validateNFDConfig enforces the NFD-service config invariants. The
// network is inherited from algod.network — the only thing left to
// validate here is an explicit APIURL override.
func validateNFDConfig(c *NFDConfig) error {
	if c.APIURL != "" {
		u, err := url.Parse(c.APIURL)
		if err != nil {
			return fmt.Errorf("zs.nfd.api_url: %w", err)
		}
		if u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("zs.nfd.api_url: must be an absolute URL with scheme and host (got %q)", c.APIURL)
		}
	}
	return nil
}

// validateTLS normalizes and validates the server.tls block. The
// actual cert parse + ACME wiring happen in internal/tls during
// startup; this just enforces shape, fills defaults, and surfaces
// obvious mis-config (missing paths, missing email) before the node
// tries to bind. Empty domain list is fine in ACME mode — it means
// "derive the apex from the operator's NFD on chain at startup"
// (see resolveACMEDomainsFromNFD in main.go).
func validateTLS(t *TLSConfig) error {
	// IPSync defaults apply regardless of TLS mode so the struct's
	// zero values become the documented defaults; mode-coupling lives
	// in validateTLSCrossRefs. A positive-but-tiny interval (typo
	// like `interval: 50ms`) is rejected outright so an enabled loop
	// can't hammer the echo endpoint.
	switch {
	case t.IPSync.Interval == 0:
		t.IPSync.Interval = defaultIPSyncInterval
	case t.IPSync.Interval < 0:
		return fmt.Errorf("server.tls.ip_sync.interval must be positive (got %s)", t.IPSync.Interval)
	case t.IPSync.Interval < minIPSyncInterval:
		return fmt.Errorf("server.tls.ip_sync.interval must be ≥ %s (got %s)", minIPSyncInterval, t.IPSync.Interval)
	}
	if t.IPSync.TTL <= 0 {
		t.IPSync.TTL = defaultIPSyncTTL
	}
	// Both families default to auto-detect (nil → enabled), so this only
	// fires when the operator explicitly turned both off while leaving
	// the loop enabled — a loop that would tick forever doing nothing.
	if t.IPSync.Enabled && !t.IPSync.IPv4Enabled() && !t.IPSync.IPv6Enabled() {
		return fmt.Errorf("server.tls.ip_sync: ipv4 and ipv6 cannot both be false when ip_sync is enabled")
	}
	switch t.Mode {
	case "":
		t.Mode = TLSModeOff
		return nil
	case TLSModeOff:
		return nil
	case TLSModeManual:
		if t.Manual.CertPath == "" || t.Manual.KeyPath == "" {
			return fmt.Errorf("server.tls.manual: cert_path and key_path are required when mode=manual")
		}
		for _, p := range []struct {
			name, path string
		}{{"cert_path", t.Manual.CertPath}, {"key_path", t.Manual.KeyPath}} {
			info, err := os.Stat(p.path)
			if err != nil {
				return fmt.Errorf("server.tls.manual.%s: %w", p.name, err)
			}
			if info.IsDir() {
				return fmt.Errorf("server.tls.manual.%s: %s is a directory", p.name, p.path)
			}
		}
		return nil
	case TLSModeACME:
		for i, d := range t.ACME.Domains {
			if strings.TrimSpace(d) == "" {
				return fmt.Errorf("server.tls.acme.domains[%d]: empty entry", i)
			}
		}
		// email is optional — when left empty, main() defaults it to
		// operator_<operator_id>@<public DNS suffix> (it's only the
		// Let's Encrypt account contact, never has to be deliverable).
		// Normalize whitespace so an all-spaces value counts as unset.
		t.ACME.Email = strings.TrimSpace(t.ACME.Email)
		if t.ACME.CacheDir == "" {
			t.ACME.CacheDir = defaultACMECacheDir
		}
		if t.ACME.DirectoryURL == "" {
			t.ACME.DirectoryURL = LetsEncryptProductionCA
		}
		if t.ACME.PropagationDelay < 0 {
			t.ACME.PropagationDelay = 0
		}
		if t.ACME.PropagationDelay == 0 {
			t.ACME.PropagationDelay = defaultACMEPropagationDelay
		}
		if t.ACME.PropagationTimeout <= 0 {
			t.ACME.PropagationTimeout = defaultACMEPropagationTTL
		}
		return nil
	default:
		return fmt.Errorf("server.tls.mode must be one of off|manual|acme, got %q", t.Mode)
	}
}

// validateTLSCrossRefs enforces TLS-config rules that depend on
// fields outside the TLSConfig block. ACME mode needs an Algorand
// network selected (testnet or mainnet — localnet has no public DNS
// suffix to provision a cert against). The same network rule applies
// to ip_sync because the apex A record only matters when the NFD has
// a public DNS suffix to attach to. nfd_app_id is NOT checked here
// because it's normally loaded from the operator box on chain at
// startup; main.go raises a clear fail-fast error if the resolved
// value is still zero by the time TLS or ip_sync comes up.
func validateTLSCrossRefs(cfg *Config) error {
	if cfg.Server.TLS.IPSync.Enabled {
		if !cfg.Server.TLS.Enabled() {
			return fmt.Errorf("server.tls.ip_sync.enabled requires server.tls.mode to be \"manual\" or \"acme\" (got %q)", cfg.Server.TLS.Mode)
		}
		switch strings.ToLower(strings.TrimSpace(cfg.Algod.Network)) {
		case "testnet", "mainnet":
		case "":
			return fmt.Errorf("server.tls.ip_sync.enabled requires algod.network to be set (testnet or mainnet)")
		default:
			return fmt.Errorf("server.tls.ip_sync.enabled is not supported on algod.network=%q (testnet | mainnet only)", cfg.Algod.Network)
		}
		// URL reconcile (defaulted on) publishes NodeRecord.baseUrl via
		// updateNodeUrl, which only makes sense when the node's own
		// listener is what discovery clients reach: ACME mode binds the
		// cert to the NFD apex (the same domain the published URL uses),
		// so this gates strictly on acme. Manual-cert operators are
		// expected to manage baseUrl out-of-band — set url.enabled: false
		// to silence the precondition.
		if cfg.Server.TLS.IPSync.URLEnabled() {
			if cfg.Server.TLS.Mode != TLSModeACME {
				return fmt.Errorf("server.tls.ip_sync.url.enabled requires server.tls.mode=%q (got %q); set server.tls.ip_sync.url.enabled: false if you manage the node's baseUrl manually", TLSModeACME, cfg.Server.TLS.Mode)
			}
			if cfg.Zs.EscrowAppID == 0 {
				return fmt.Errorf("server.tls.ip_sync.url.enabled requires zs.escrow_app_id to be set (cannot submit updateNodeUrl without it)")
			}
		}
	}
	if cfg.Server.TLS.Mode != TLSModeACME {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Algod.Network)) {
	case "testnet", "mainnet":
		return nil
	case "":
		return fmt.Errorf("server.tls.mode=\"acme\" requires algod.network to be set (testnet or mainnet)")
	default:
		return fmt.Errorf("server.tls.mode=\"acme\" is not supported on algod.network=%q (testnet | mainnet only)", cfg.Algod.Network)
	}
}

// validateTEE enforces the opt-in TEE invariants.
//
// The hard rule is `tee.dataflow`, not `llm.provider`. Under the
// default sealed_local the prompt must be decrypted and answered
// inside the CVM and never leave it, because forwarding plaintext to a
// remote API would silently leak the very prompt material the TEE is
// meant to seal — see validateSealedLocal for why that is a statement
// about the ENGINE's location rather than about one provider name.
// Under
// attested_passthrough the operator has explicitly declared that
// plaintext leaves the CVM for one named upstream, and the checks
// change to the ones that make THAT claim true: a passthrough
// provider, and an upstream whose zero-retention the node enforces
// per request rather than takes on faith.
//
// Every arm is fail-closed. An unknown dataflow, an unknown mode, a
// passthrough with no enforceable retention signal, and a
// stderr-dumping debug knob all refuse to start.
//
// nvidia-cc-* additionally need a working NRAS URL; dstack-tdx does
// not, and requiring one there would demand an endpoint the mode never
// calls.
func validateTEE(cfg *Config) error {
	// tee.upstream_attestation is validated BEFORE the mode switch, because it
	// is the one block under tee.* that does not describe this node's own
	// enclave — it constrains what this node forwards to, which is a claim a
	// node with no TEE at all can make and enforce. main.go's boot gate runs it
	// on cfg.TEE.UpstreamAttestation.Enabled() alone for exactly that reason.
	//
	// Validating it inside the mode switch left tee.mode=none reaching the
	// fatal boot gate with nothing checked. The gate fails CLOSED there
	// (CheckModelProviders refuses an empty allow-list), so it was never a hole
	// — but the operator met "no allowed upstream providers configured" from a
	// network-facing appraisal instead of a config error naming the field, and
	// the other three refusals (protocol, dstack env names, provider) never ran
	// at all.
	if cfg.TEE.UpstreamAttestation.Enabled() {
		if err := validateUpstreamAttestation(cfg); err != nil {
			return err
		}
	}

	switch cfg.TEE.Mode {
	case "", TEEModeNone:
		return nil
	case TEEModeStub, TEEModeNvidiaCCTDX, TEEModeNvidiaCCSEVSNP, TEEModeDstackTDX:
		// fall through to the dataflow gate + per-mode validation below
	default:
		return fmt.Errorf("tee.mode %q is not supported (must be one of %q, %q, %q, %q, %q)",
			cfg.TEE.Mode, TEEModeNone, TEEModeStub, TEEModeNvidiaCCTDX, TEEModeNvidiaCCSEVSNP, TEEModeDstackTDX)
	}

	if cfg.LLM.OpenAI.DebugDumpErrors {
		return fmt.Errorf("llm.openai.debug_dump_errors must be false under tee.mode=%q — it writes decrypted prompt/response content to stderr, defeating the seal the TEE exists to provide", cfg.TEE.Mode)
	}

	switch cfg.TEE.ResolvedDataflow() {
	case TEEDataflowSealedLocal:
		if err := validateSealedLocal(cfg); err != nil {
			return err
		}
	case TEEDataflowAttestedPassthrough:
		if err := validateAttestedPassthrough(cfg); err != nil {
			return err
		}
	default:
		return fmt.Errorf("tee.dataflow %q is not supported (must be %q or %q; empty means %q)",
			cfg.TEE.Dataflow, TEEDataflowSealedLocal, TEEDataflowAttestedPassthrough, TEEDataflowSealedLocal)
	}

	if cfg.TEE.Mode == TEEModeStub {
		return nil
	}
	if cfg.TEE.Attestation.RefreshInterval <= 0 {
		return fmt.Errorf("tee.attestation.refresh_interval must be > 0 for tee.mode=%q", cfg.TEE.Mode)
	}

	// nvidia-cc-* alone needs a verifier to point at. dstack-tdx mints
	// its quote from the local guest agent and makes no NRAS call, so
	// demanding the URL there would be asking for an endpoint that is
	// never contacted.
	switch cfg.TEE.Mode {
	case TEEModeNvidiaCCTDX, TEEModeNvidiaCCSEVSNP:
		if cfg.TEE.Attestation.NRASURL == "" {
			return fmt.Errorf("tee.attestation.nras_url is required for tee.mode=%q (default: https://nras.attestation.nvidia.com)", cfg.TEE.Mode)
		}
		if !strings.HasPrefix(cfg.TEE.Attestation.NRASURL, "http://") && !strings.HasPrefix(cfg.TEE.Attestation.NRASURL, "https://") {
			return fmt.Errorf("tee.attestation.nras_url must start with http:// or https://")
		}
	}

	// pccs_url is optional (empty = the built-in default), but a value
	// that is present must be usable. The endpoints are built by string
	// concatenation onto this base, so a stray `?` or `#` silently
	// mangles all four — and because the fetch is deliberately never
	// fatal, the only symptom would be a WARN per mint and collateral
	// that never appears. Failing at startup is what makes a typo
	// findable.
	if raw := cfg.TEE.Attestation.PCCSURL; raw != "" {
		u, err := url.Parse(raw)
		switch {
		case err != nil:
			return fmt.Errorf("tee.attestation.pccs_url is not a URL: %w", err)
		case u.Scheme != "http" && u.Scheme != "https":
			return fmt.Errorf("tee.attestation.pccs_url must be http:// or https://, got %q", raw)
		case u.Host == "":
			return fmt.Errorf("tee.attestation.pccs_url has no host: %q", raw)
		// Tested on the RAW string, not on the parsed URL. `url.Parse`
		// reports `Fragment == ""` for a bare trailing `#` and
		// `RawQuery == ""` for a bare trailing `?` (it records the
		// latter as `ForceQuery` instead), so the parsed-field check
		// this replaces let through exactly the two one-keystroke
		// typos it was written to catch — and they are the worst kind,
		// because concatenation then buries the whole endpoint path in
		// a fragment or query and every fetch silently hits `/`.
		case strings.ContainsAny(raw, "?#"):
			return fmt.Errorf("tee.attestation.pccs_url must be a base URL with no query or "+
				"fragment (the four certification endpoints are appended to it): %q", raw)
		}
	}
	return nil
}

// validateSealedLocal enforces the sealed_local invariant: the prompt
// is decrypted inside the CVM and never leaves it.
//
// THE RULE IS ABOUT WHERE THE ENGINE IS, NOT WHAT IT IS CALLED. This
// checked `llm.provider == "local"` — the supervised llama.cpp child —
// because that was the only in-CVM engine that existed. A digest-pinned
// engine running as a second service in the SAME measured compose is
// equally inside the seal, and refusing it would have forced every
// confidential node onto one runtime for a reason that was never the
// actual property.
//
// So the predicate is: the engine is covered by the measurement AND
// reachable only over loopback.
//
// ONLY THE SECOND HALF IS CHECKABLE HERE, and that gap is the important
// thing to understand before touching this. Nothing in a config file
// can prove an engine is inside the measurement — that holds
// structurally, because the sidecar is a digest-pinned service in the
// compose document dstack hashes into RTMR3, which is what the payer
// verifies via compose_hash. A reader who assumes this function
// established it will eventually "simplify" the loopback check away.
//
// isLoopbackBackend carries the first half's real weight and is
// deliberately strict in the fail-closed direction: it admits only the
// runtimes that identify themselves as TERMINAL (lmstudio, llamacpp,
// kronk, comfyui) and refuses `openai_passthrough` even on 127.0.0.1,
// because an opaque OpenAI-compatible endpoint on a local port may
// forward onward and a local relay to a hosted API is indistinguishable
// from here.
//
// The image clause then applies for the SAME reason it applies to
// attested_passthrough, and it would be incoherent to enforce it more
// weakly here: in_enclave is the STRONGER of the two claims, so a route
// that breaks the weaker one breaks this one too.
//
// The built-in tools are NOT part of that, and the asymmetry is the
// thing to understand before gating them here — see
// Config.EgressBuiltinTools.
func validateSealedLocal(cfg *Config) error {
	if cfg.LLM.Provider != "local" && !(sealedLocalMeasuresSidecar(cfg.TEE.Mode) &&
		isLoopbackBackend(cfg.LLM.Provider, cfg.LLM.OpenAI.BaseURL)) {
		// The sidecar half is only OFFERED where something measures a
		// sidecar. Naming it under a mode that cannot cover one would
		// send an operator to build a deployment this gate will refuse
		// however they configure it.
		sidecar := " or a terminal runtime on a loopback base_url (lmstudio, llamacpp, kronk), pinned by digest as a service in this same measured compose"
		if !sealedLocalMeasuresSidecar(cfg.TEE.Mode) {
			sidecar = fmt.Sprintf(" — tee.mode=%q has no measured deployment artifact that could cover a separate engine process, so the loopback-sidecar shape is not available under it and only the supervised child is", cfg.TEE.Mode)
		}
		return fmt.Errorf("tee.mode=%q with tee.dataflow=%q requires an engine inside the CVM: llm.provider=local (the supervised LocalLlamaProvider, node/internal/llm/local.go)%s. Got llm.provider=%q at %q, and forwarding plaintext there would leak the very prompts the TEE is meant to seal. Note that openai_passthrough is refused even on 127.0.0.1 — it is an opaque endpoint that may forward onward. Declare tee.dataflow=%q if you intend to forward to a named zero-retention upstream",
			cfg.TEE.Mode, TEEDataflowSealedLocal, sidecar, cfg.LLM.Provider, cfg.LLM.OpenAI.BaseURL, TEEDataflowAttestedPassthrough)
	}
	return validateTEEEgressImage(cfg, TEEDataflowSealedLocal)
}

// validateUpstreamAttestation checks that a tee.upstream_attestation block is
// configured well enough for the claim it unlocks.
//
// Every refusal here is a case where the block would LOOK configured and
// verify less than an operator reading their own YAML would assume. That is
// the only failure mode worth spending a boot error on: a block that is
// obviously absent already falls through to clause 2's message.
func validateUpstreamAttestation(cfg *Config) error {
	ua := cfg.TEE.UpstreamAttestation

	switch ua.Protocol {
	case TEEUpstreamProtocolACI1:
		if err := validateACIUpstream(cfg, ua); err != nil {
			return err
		}
	case TEEUpstreamProtocolTinfoilV3, TEEUpstreamProtocolTinfoilGatewayV1:
		if err := validateTinfoilUpstream(ua); err != nil {
			return err
		}
	default:
		return fmt.Errorf("tee.upstream_attestation.protocol %q is not supported (%q, %q or %q)",
			ua.Protocol, TEEUpstreamProtocolACI1, TEEUpstreamProtocolTinfoilV3, TEEUpstreamProtocolTinfoilGatewayV1)
	}

	if ua.RefreshInterval < 0 {
		return fmt.Errorf("tee.upstream_attestation.refresh_interval must not be negative (got %s)", ua.RefreshInterval)
	}
	return validateUpstreamRoute(cfg)
}

// tinfoilRepoName is an "owner/name": a GitHub repository or a Tinfoil
// config-registry project, which share the form. Anything looser would let a
// require_model_repos entry match nothing the router can name, which reads as
// a constraint while refusing every boot.
var tinfoilRepoName = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)

func validateTinfoilUpstream(ua TEEUpstreamAttestationConfig) error {
	if len(ua.RequireUpstreamProviders) > 0 {
		return fmt.Errorf("tee.upstream_attestation.require_upstream_providers is an %q field and %s ignores it; use require_model_repos", TEEUpstreamProtocolACI1, ua.Protocol)
	}
	if len(ua.AllowRootBackdoorEnv) > 0 {
		return fmt.Errorf("tee.upstream_attestation.allow_root_backdoor_env names dstack root-shell channels, which a Tinfoil enclave does not have; %s ignores it", ua.Protocol)
	}
	if len(ua.RequireModelRepos) == 0 {
		if ua.Protocol == TEEUpstreamProtocolTinfoilGatewayV1 {
			return fmt.Errorf("tee.upstream_attestation requires a non-empty require_model_repos under %s: it names the config-registry projects (for example %q) a model enclave must run before a prompt is sealed to it",
				ua.Protocol, "tinfoil-inference/gpt-oss-120b")
		}
		return fmt.Errorf("tee.upstream_attestation requires a non-empty require_model_repos under tinfoil/v3: appraising the router does not establish which model enclave it forwards to. List the config-registry projects (for example %q), or the repository for a model whose map entry names no project, whose enclaves may serve this node's models",
			"tinfoil-inference/gpt-oss-120b")
	}
	for i, r := range ua.RequireModelRepos {
		if !tinfoilRepoName.MatchString(r) {
			return fmt.Errorf("tee.upstream_attestation.require_model_repos[%d] = %q is not an owner/name: a config-registry project or a GitHub repository", i, r)
		}
	}
	return nil
}

func validateACIUpstream(cfg *Config, ua TEEUpstreamAttestationConfig) error {
	if len(ua.RequireModelRepos) > 0 {
		return fmt.Errorf("tee.upstream_attestation.require_model_repos is a %q field and aci/1 ignores it; use require_upstream_providers", TEEUpstreamProtocolTinfoilV3)
	}

	// An ACI gateway is a ROUTER. Verifying its enclave says which code
	// read the prompt first, not which vendor ran the model — measured
	// 2026-09-24, inference.phala.com fans out to at least four operators
	// and one of them was serving with `tcb_up_to_date: refuted`. Without
	// this list the tier names an enclave it checked and forwards to one
	// it did not.
	//
	// The message names no dataflow: this check now runs on the block alone, so
	// a node with tee.mode unset reaches it too, and quoting attested_passthrough
	// there would point the operator at a key they never set.
	if len(ua.RequireUpstreamProviders) == 0 {
		return fmt.Errorf("tee.upstream_attestation requires a non-empty require_upstream_providers: the gateway at %q routes each model to one of several independent operators, so verifying the gateway's own enclave does not establish who runs the weights. List the providers whose enclaves this node accepts",
			cfg.LLM.OpenAI.BaseURL)
	}
	for i, p := range ua.RequireUpstreamProviders {
		if strings.TrimSpace(p) == "" {
			return fmt.Errorf("tee.upstream_attestation.require_upstream_providers[%d] is empty", i)
		}
	}

	// A name that is not a root-shell channel cannot be exempted,
	// because attest.VerifyUpstreamAppCompose ignores it — so accepting
	// it here would let an operator write a concession that reads as
	// broader than the one actually taken, in a file payers read.
	backdoors := attest.RootBackdoorEnvs()
	for _, name := range ua.AllowRootBackdoorEnv {
		if !slices.ContainsFunc(backdoors, func(b string) bool {
			return strings.EqualFold(strings.TrimSpace(name), b)
		}) {
			return fmt.Errorf("tee.upstream_attestation.allow_root_backdoor_env names %q, which is not a dstack root-shell channel (%s) — this key exempts ONLY those, and listing anything else overstates the concession to anyone reading this measured config",
				name, strings.Join(backdoors, ", "))
		}
	}
	return nil
}

// validateUpstreamRoute holds the LLM route to what either protocol needs.
func validateUpstreamRoute(cfg *Config) error {
	// The verifier speaks to a REMOTE OpenAI-compatible gateway. A
	// locally-hosted runtime has no attestation surface at all, so every boot
	// against one would fail at the first fetch — but it would fail as
	// "the gateway did not answer", which reads as a network problem
	// rather than as a configuration that can never work. Refusing here
	// names the actual mistake. `local`/`vertexai` are refused for the
	// same reason, and image_llm is out of scope entirely: its models are
	// excluded from the catalog gate (see HayaiConfig.TextModelIDs).
	//
	// The literal, deliberately not ImageBackendOpenAIPassthrough: that
	// constant names a value of image_llm.provider, and the two happening
	// to spell the same string today is not a reason to make a rename
	// there silently change this check.
	if cfg.LLM.Provider != "openai_passthrough" {
		return fmt.Errorf("tee.upstream_attestation requires llm.provider \"openai_passthrough\" (got %q): the verifier appraises a remote %s upstream, and a locally-hosted runtime publishes no attestation to appraise",
			cfg.LLM.Provider, cfg.TEE.UpstreamAttestation.Protocol)
	}

	// THE CATALOG GATE NEEDS A CATALOG, and refusing here is the same
	// diagnosis fix the provider and repository checks are: an
	// image-only node has no text models, so the boot gate reaches
	// CheckModelProviders with nothing to check and fails with "an upstream
	// verifier over an empty catalog asserts nothing" — from a
	// network-facing appraisal, which reads as a gateway problem. It is a
	// configuration that can never work, and this is where an operator can
	// act on it. TextModelIDs, not Models: a dedicated image model is
	// excluded from the gate, so a node declaring only those is this case.
	if len(cfg.Zs.TextModelIDs()) == 0 {
		return fmt.Errorf("tee.upstream_attestation has no text models to gate: the catalog " +
			"check holds each declared model to require_upstream_providers or require_model_repos, and a node with " +
			"no token-output models in hayai.models declares nothing for it to hold. Either " +
			"declare the models this node serves through the gateway, or remove the block — " +
			"an appraisal over an empty catalog asserts nothing")
	}

	// THE IMAGE ROUTE IS NOT COVERED BY ANY OF THIS, so it may not point at
	// the same gateway. image_llm is a backend the OPERATOR aims, invisible
	// to the caller, and nothing in the verifier touches it: no pinned
	// transport, no §5.3 constraint, no receipt. A node with both pointed at
	// the gateway would send image prompts to it unpinned and unverified
	// while publishing upstream_attestation about the text route.
	//
	// Refused rather than noted, on validateTEEEgressImage's reasoning: a
	// remote image backend is the normal deployment and the likelier
	// misconfiguration, not the rarer one. upstream_attested names this
	// block, and a chat model that reached the gateway's host unpinned
	// through its image tools would carry that tier about a route nothing
	// verified.
	if img := strings.TrimSpace(cfg.ImageLLM.OpenAI.BaseURL); img != "" &&
		sameUpstreamHost(img, cfg.LLM.OpenAI.BaseURL) {
		return fmt.Errorf("image_llm.openai.base_url points at the same host as the attested "+
			"upstream (%q), but tee.upstream_attestation covers the TEXT route only — the "+
			"image route gets no channel pin, no serving constraint and no receipt check, so "+
			"image prompts would travel there unverified while the node publishes an "+
			"appraisal. Point image_llm elsewhere, or run it on this machine", img)
	}
	return nil
}

// sameUpstreamHost reports whether two base URLs name the same host, so the
// image route cannot silently ride the text route's appraisal. Compared on host
// alone: the path segment is the API root and says nothing about who answers.
func sameUpstreamHost(a, b string) bool {
	ua, erra := url.Parse(strings.TrimSpace(a))
	ub, errb := url.Parse(strings.TrimSpace(b))
	if erra != nil || errb != nil || ua.Hostname() == "" || ub.Hostname() == "" {
		return false
	}
	return strings.EqualFold(ua.Hostname(), ub.Hostname())
}

// validateAttestedPassthrough enforces the rung-1 invariants: the
// prompt leaves the CVM, so everything that makes that acceptable has
// to be checkable rather than promised.
//
// The claim being made to a payer is "your prompt is readable by
// exactly one party — the named upstream — under their zero-retention
// terms, and the node operator is not that party and cannot become
// it". Each check below is one clause of that sentence.
// refuseBaseURLUserinfo refuses `user@` in either upstream base_url, in
// every mode. The HTTP client dials the host AFTER the `@`, while
// inject.InferDialect reads a URL carrying userinfo as generic — so
// `https://x@api.x.ai/v1` reaches xAI with the zero-retention gate and
// the OpenRouter privacy pin both keyed off, since each is gated on the
// dialect. Credentials belong in api_key anyway.
func refuseBaseURLUserinfo(cfg *Config) error {
	for _, f := range []struct{ name, url string }{
		{"llm.openai.base_url", cfg.LLM.OpenAI.BaseURL},
		{"image_llm.openai.base_url", cfg.ImageLLM.OpenAI.BaseURL},
	} {
		if f.url == "" {
			continue
		}
		if u, err := url.Parse(strings.TrimSpace(f.url)); err == nil && u.User != nil {
			return fmt.Errorf("%s must not carry userinfo (user@host) — put credentials in api_key", f.name)
		}
	}
	return nil
}

func validateAttestedPassthrough(cfg *Config) error {
	// Clause 1: there IS a named upstream. `local` runs the weights
	// in-CVM (that is sealed_local, declared the other way round), and
	// `vertexai` authenticates out-of-band with no ZDR signal to check.
	if !cfg.LLM.UsesOpenAIBlock() {
		return fmt.Errorf("tee.dataflow=%q requires a passthrough llm.provider with a base_url to name (got %q) — the whole claim is that plaintext reaches exactly one identified upstream, and %q has none to identify",
			TEEDataflowAttestedPassthrough, cfg.LLM.Provider, cfg.LLM.Provider)
	}

	// Clause 1b: the upstream is IDENTIFIED by its URL, so the URL has to be
	// https and has to name its host unambiguously. Over plain http, whoever
	// controls the host's network or DNS answers as the upstream — including
	// with the zero-retention header clause 2 relies on — and the prompt and
	// API key cross that network in the clear. Userinfo, escapes and anything
	// else outside inject.HTTPSUpstreamHost's subset are refused because the
	// payer's verifier re-applies that exact parse to the posture this URL
	// becomes (inject.NamedUpstreamAdmissible), and a URL the two could read
	// as different hosts would make that check meaningless.
	if _, ok := inject.HTTPSUpstreamHost(cfg.LLM.OpenAI.BaseURL); !ok {
		return fmt.Errorf("tee.dataflow=%q requires llm.openai.base_url to be an https URL with a plain host name and no userinfo (got %q) — it is the upstream the attested posture names, and a payer's verifier refuses any other shape",
			TEEDataflowAttestedPassthrough, cfg.LLM.OpenAI.BaseURL)
	}
	// attest.HPosture refuses invalid UTF-8 (JSON cannot carry it), so a
	// base_url that slipped a bad byte past the host check above would boot
	// and then fail every evidence mint. Refuse it here, where it is a
	// config error rather than a de-routed node.
	if !utf8.ValidString(cfg.LLM.OpenAI.BaseURL) {
		return fmt.Errorf("tee.dataflow=%q requires llm.openai.base_url to be valid UTF-8 — it is hashed into the attested posture", TEEDataflowAttestedPassthrough)
	}

	// Clause 2: that upstream's zero-retention is ENFORCED, not
	// declared. `llm.upstream_zdr_declared` is deliberately not
	// accepted: it is an operator assertion the node cannot check, and
	// an unverifiable assertion inside an attested image is still
	// unverifiable — the measurement would certify that we faithfully
	// forward to somewhere we have no evidence about.
	//
	// The bar for adding an upstream here is building a real
	// enforcement mechanism for it, never widening a name list.
	//
	// AND A REAL MECHANISM IS STILL NOT ENOUGH ON ITS OWN. That is the
	// half this gate reads as a technicality without, because OpenRouter
	// HAS one: EnforceUpstreamPrivacy pins provider.zdr on every body and
	// VerifyOpenRouterZDRCoverage fails boot when a declared model has no
	// ZDR endpoint at all. Note which axis that wins on and which it does
	// not. On PREVENTION TIMING it beats xAI — the pin is pre-flight, so a
	// retaining endpoint never serves the request, where xAI's prompt is
	// already delivered and processed by the time the node reads the
	// header. On EVIDENCE it loses, which is the axis the retention ladder
	// is ordered by and the axis this dataflow is about: read
	// inject.RetentionUpstreamEnforced's "Verified INDIRECTLY" in full
	// before quoting it — dropping that word turns a statement about proof
	// into one about safety. Refused for four things no request-level pin
	// can reach:
	//
	//  1. Nobody here can tell whether the pin was honoured. xAI's header
	//     is evidence arriving with each response, so an upstream that
	//     stops honouring the arrangement is caught on the next request. A
	//     broker that ignored provider.zdr would be indistinguishable from
	//     one that obeyed it. Under a dataflow whose premise is "checkable
	//     rather than promised" that asymmetry decides it on its own.
	//  2. OpenRouter's OWN storage is governed by a DIFFERENT control from
	//     the one the pin sets: the account's prompt-logging opt-in, not
	//     the ZDR / data-policy routing filter. Read
	//     inject.EnforceUpstreamPrivacy's godoc precisely here — its "why
	//     nothing has to read the operator's dashboard" argument is about
	//     the ZDR settings, which the request-level pin provably dominates
	//     (tighten-only), and it is correct about those. It says nothing
	//     about prompt logging, which no API exposes and the pin does not
	//     touch. Under this dataflow the OPERATOR owns that account, so
	//     switching logging on reads every payer's prompt back while every
	//     attestation claim stays true — clause 3's threat model exactly,
	//     and ForcesStoreFalse is the lever that closes it for xAI with no
	//     equivalent here.
	//  3. Its "ZDR" is not "no persistence": implicit KV caching to
	//     on-prem SSD is classified ZDR-compliant, deliberately unlike
	//     Google's reading of the same word.
	//  4. A broker means posture.upstream_base_url names a party that does
	//     not read the prompt. The measured image fixes "send to
	//     openrouter.ai with zdr:true"; it does not fix WHO READS IT, and
	//     attestation can only certify what the image determines.
	//
	// Note what that rules out: pinning provider.only in the measured
	// config would answer (4) and none of the rest, so it is not the
	// widening it looks like.
	//
	// THE ONE WIDENING THAT DOES CLEAR THAT BAR is an upstream that
	// attests its own enclave — tee.upstream_attestation. Check the four
	// refusals above against it rather than taking the sentence on
	// faith, because they are what the bar IS:
	//
	//   (1) is answered by a nonce-bound appraisal the payer can repeat
	//       at report_url with no API key, and a channel pinned to the
	//       key it attests. ACI/1 adds a per-request signed receipt
	//       naming the enclave that served the prompt; only this node
	//       can fetch it (§7.6 binds a receipt to the requesting
	//       credential), so the node checks it and the payer cannot.
	//   (2) stops applying: there is no operator-owned dashboard behind
	//       a measured image. What the enclave does with the prompt is
	//       a property of code whose digest is pinned.
	//   (4) inverts usefully: an ACI gateway or a Tinfoil router DOES
	//       read the prompt, inside an enclave, and names where it
	//       forwards (ACI's signed session documents, Tinfoil's model
	//       map read through the pin) — so posture.upstream_base_url
	//       finally names a party that genuinely handles plaintext.
	//
	// (3) — implicit KV caching — is NOT answered by the appraisal, and
	// neither is weights provenance. tinfoil/v3 narrows (3) to one payer's
	// own cache (TinfoilAttestor.PinRequest, and the router's measured
	// CACHE_SALT_ENABLED). That is why this widening buys a tier below
	// sealed local rather than beside it, and why the honest sentence
	// names the number of enclaves rather than claiming there are none.
	upstreamAttested := cfg.TEE.UpstreamAttestation.Enabled()
	if !cfg.LLM.RequiresZeroDataRetention() && !upstreamAttested {
		// "Is this a broker" is a property of the URL alone, so it is the
		// URL-LEVEL predicate that picks the explanation. The route-level
		// one also answers "is the pin live", and routing the released-pin
		// case to the generic message would hand it a lecture about
		// upstream_zdr_declared — a knob just as irrelevant there, since
		// this upstream HAS a mechanism and the operator merely switched
		// it off. PermitsUpstreamRetention then picks the wording, so the
		// message never describes a pin this node is not sending.
		if cfg.LLM.OpenAI.EnforcesUpstreamPrivacy() {
			pin := "the zero-data-retention pin this node puts on every request to it constrains the endpoint that answers them"
			if cfg.LLM.PermitsUpstreamRetention() {
				pin = "llm.allow_upstream_retention has switched off the zero-data-retention pin for it, and even in force that pin would constrain only the endpoint that answers a request"
			}
			return fmt.Errorf("tee.dataflow=%q cannot be served through a broker (currently %q): %s — while the broker in front of that endpoint reads the prompt too, its own retention is a separate account-level prompt-logging setting you control and no API exposes for reading, and nothing here can tell whether either was honoured. posture.upstream_base_url would name a party that neither reads the prompt nor answers for keeping it. Serve this upstream from a node with no tee.mode instead",
				TEEDataflowAttestedPassthrough, cfg.LLM.OpenAI.BaseURL, pin)
		}
		return fmt.Errorf("tee.dataflow=%q requires either an llm.openai.base_url whose zero-data-retention the node CONFIRMS per response (currently %q), or a tee.upstream_attestation block naming a protocol whose enclave this node verifies; llm.upstream_zdr_declared is not sufficient — an assertion the node cannot check does not become checkable by being attested",
			TEEDataflowAttestedPassthrough, cfg.LLM.OpenAI.BaseURL)
	}

	// Clause 2b used to live here — "if the upstream is admitted on
	// ATTESTATION, that attestation has to be configured well enough to mean
	// something". It moved to the TOP of validateTEE, ahead of the mode switch,
	// because the block is not a statement about our own enclave and a node with
	// tee.mode unset can set it and reach the same fatal boot gate. Running it
	// only here left that node's block unvalidated. Nothing is needed in its
	// place: by the time clause 2 has admitted the upstream on `upstreamAttested`,
	// validateTEE has already refused every malformed version of it.

	// Clause 3: the operator cannot become the reader. Under rung 1
	// the operator owns the upstream account, so upstream retention is
	// precisely how they would read prompts back while every
	// attestation claim stayed true. inject.DefaultStoreFalse only
	// fills in an omitted `store`, so the override has to become
	// unconditional — see Config.ForcesStoreFalse, which is what the
	// serving path reads.
	//
	// Nothing to validate here; the note is the point, because the
	// hole is invisible at this layer and closing it lives elsewhere.

	// Clause 4: the image route must not be a side door out. validateTEE
	// historically constrained only llm.provider, so a confidential node
	// could point image_llm at any hosted backend — and a prompt sent
	// there has left the enclave just as surely.
	//
	// THE CHECK IS PER-PROVIDER BECAUSE THE PROVIDERS FAIL DIFFERENTLY,
	// and gating the whole clause on UsesOpenAIBlock() (i.e. on
	// openai_passthrough) left the larger hole open: a `comfyui` route
	// pointed at another host was never examined at all, so the node
	// started cleanly while publishing a posture naming ONE upstream and
	// shipping every zs_image_* call to a second, unnamed one. That is
	// the likelier misconfiguration, not the rarer — a remote ComfyUI on
	// a GPU box is the normal way to run one, and this deployment's CVM
	// is CPU-only.
	//
	// Clause 5, the one with no check: the built-in tools also send
	// prompt-derived content off the machine, and are deliberately NOT
	// refused. They are not a route the node picks — they exist for a
	// request only because the caller listed them in tools[]. See
	// Config.EgressBuiltinTools for why that difference decides it, and
	// why clause 4 is not the same case wearing a different hat.
	return validateTEEEgressImage(cfg, TEEDataflowAttestedPassthrough)
}

// EgressBuiltinTools are the built-in tools this config has enabled that
// send prompt-derived content off the machine. zs_get_time is
// deliberately absent: it computes locally and reaches nobody.
//
// THESE ARE WARNED ABOUT UNDER tee.mode, NEVER REFUSED, AND THIS IS
// WHERE THE REASON LIVES — because the tempting refusal has a clean
// argument behind it: the posture is a node-level static claim with no
// shape in which to say "…unless the caller enables a tool". That is
// sound about the posture block and answers the wrong question. The
// question is who decides, and it is not ours to take: a built-in tool
// exists for a request ONLY because the caller put {"type":"zs_web_…"}
// in the sealed body's tools[] (SPEC § 3d). Refusing here would move
// that choice to the operator and leave a node with no tee.mode as the
// only way to offer web search.
//
// TWO THINGS MAKE THE CALLER'S OMISSION A GUARANTEE, and dropping the
// second is the easy misread. The sealed body plus the admission tag
// over sha256(body) fix what was ASKED FOR, so no relay can add a tool.
// The MEASUREMENT fixes what this binary does with that — an allowlisted
// image is one known to dispatch a built-in only on a caller-listed
// type. Sealed bytes alone are a statement about the caller and say
// nothing about the node, so "the payer's own request proves it" is only
// half an argument and must not be written down as the whole one.
//
// So the posture and the retention tier describe the INFERENCE ROUTE:
// where this node sends the prompt in order to produce an answer.
// Disclosure carries the rest — /v1/zs/details advertises
// builtin_tools[], so a payer sees the egress on offer before sealing
// anything, and main.go WARNs at startup so the operator sees it too.
//
// THE IMAGE ROUTE HAS NO SUCH PROPERTY, which is why
// validateTEEEgressImage does refuse. image_llm is a backend the
// OPERATOR points somewhere; a caller asking for an image cannot see or
// choose where it goes, and a dedicated image model reaches it with no
// tool involved at all. Reading these two as one case is the mistake
// this comment exists to prevent, in both directions.
func (c *Config) EgressBuiltinTools() []string {
	if !c.Zs.BuiltinTools.IsEnabled() {
		return nil
	}
	var on []string
	if c.Zs.BuiltinTools.WebSearch.IsEnabled() {
		on = append(on, "zs_web_search")
	}
	if c.Zs.BuiltinTools.ImageSearch.IsEnabled() {
		on = append(on, "zs_image_search")
	}
	if c.Zs.BuiltinTools.WebRead.IsEnabled() {
		on = append(on, "zs_web_read")
	}
	return on
}

// sealedLocalMeasuresSidecar reports whether this TEE mode has a measured
// deployment artifact that can cover a separate engine process.
//
// IT IS AN ALLOWLIST BECAUSE THE SIDECAR ARGUMENT IS PLATFORM-SPECIFIC, and
// nothing else in validateSealedLocal can notice when it stops holding. The
// loopback arm is safe only because dstack hashes the whole compose document
// — engine service, image digest and all — into RTMR3, so a payer checking
// compose_hash learns which engine ran. There is no compose document under
// nvidia-cc-*: a mode that mints a quote over the node binary alone would
// admit an arbitrary process on 127.0.0.1 with nothing measuring it, while
// every test here stayed green.
//
// stub is included deliberately. It is a laptop-development mode whose
// evidence is untrusted by construction — a verifier accepts it only with
// AllowStub, which production leaves false — so admitting the sidecar shape
// there costs nothing and lets the deployment be rehearsed off-platform.
//
// A new non-stub mode must therefore opt in HERE, by establishing what
// measures its engine, rather than inheriting an argument made about a
// different platform. TestValidateTEE_SealedLocalSidecarIsModeGated pins it.
func sealedLocalMeasuresSidecar(mode string) bool {
	switch mode {
	case TEEModeDstackTDX, TEEModeStub:
		return true
	default:
		return false
	}
}

// imageBackendBaseURL returns the base URL of whichever image backend
// image_llm.provider actually selects.
//
// It exists because each backend reads its OWN block, so a caller that
// hardcodes one of them is right for one provider and silently wrong for the
// others — reading an empty string, which no predicate here treats as an
// error and every message prints as `at ""`.
//
// The empty default is deliberate and fail-closed: an unknown provider yields
// "", which isLoopbackBackend refuses (it refuses the provider name first
// anyway), so a backend added without updating this cannot become locally
// trusted by accident.
func imageBackendBaseURL(c *ImageLLMConfig) string {
	switch c.Provider {
	case ImageBackendComfyUI:
		return c.ComfyUI.BaseURL
	case ImageBackendComfyUICloud:
		return c.ComfyUICloud.BaseURL
	default:
		return c.OpenAI.BaseURL
	}
}

// teeEgressClaim renders the sentence the given dataflow's posture puts
// on the wire, so an egress refusal names the specific claim it would
// break rather than a generic one.
//
// The two are not the same sentence and the refusals must not pretend
// they are: attested_passthrough names each API that receives a prompt under
// confirmed zero-retention terms, which a backend the operator runs cannot
// show, while sealed_local claims the prompt reaches NOBODY, so any egress at
// all contradicts it.
func teeEgressClaim(dataflow string) string {
	if dataflow == TEEDataflowAttestedPassthrough {
		return "the posture block names only APIs whose zero retention the node confirms, and it cannot confirm this backend's"
	}
	return "the posture block claims the prompt never leaves this CVM (plaintext_terminates: in_enclave)"
}

// validateTEEEgressImage enforces the IMAGE route under either
// dataflow: it is either in-enclave or a named,
// confirmed-zero-retention upstream.
//
// A backend the OPERATOR points somewhere that the posture does not
// account for is a claim the node cannot make. This function covers
// that route and no other — in particular NOT the built-in tools, which
// are caller-authored rather than operator-chosen. That distinction is
// the whole reason the two are handled differently; see
// Config.EgressBuiltinTools.
//
// Under sealed_local only the loopback arm can pass: there is no named
// upstream in an in_enclave posture, so a hosted image API is refused
// no matter how good its retention story is. The remote-ComfyUI case is
// the one that actually bites, because a GPU box on the LAN is the
// normal way to run one and this CVM may be CPU-only.
func validateTEEEgressImage(cfg *Config, dataflow string) error {
	switch {
	case cfg.ImageLLM.Provider == "":
		// No image route at all.
		return nil

	case cfg.ImageLLM.UsesOpenAIBlock():
		// Under sealed_local there is no arm here that can pass. The
		// posture names no upstream at all, so "we confirm its
		// zero-retention" answers a question in_enclave never asks —
		// the prompt has still left the CVM. Refused before the ZDR
		// check rather than after, so the message names the real
		// reason instead of sending an operator to fix a retention
		// setting that would not have helped.
		//
		// The wording deliberately does NOT say "off this machine".
		// UsesOpenAIBlock is true for openai_passthrough whatever the
		// URL, so an operator running a local OpenAI-compatible image
		// server on 127.0.0.1 would be told a loopback address is
		// remote. The refusal is still right — it is the same opaque
		// endpoint the text route refuses on loopback, per
		// isLoopbackBackend — so the message gives that reason instead.
		if dataflow != TEEDataflowAttestedPassthrough {
			return fmt.Errorf("tee.dataflow=%q also constrains the image route: image_llm.provider=%q at %q is an opaque OpenAI-compatible endpoint that may forward onward, so a zs_image_* tool call cannot be shown to stay in the CVM — %s. Run the image backend inside the CVM as a terminal runtime (a loopback comfyui base_url), drop the image route, or declare tee.dataflow=%q if you intend to forward to a named zero-retention upstream",
				dataflow, cfg.ImageLLM.Provider, cfg.ImageLLM.OpenAI.BaseURL, teeEgressClaim(dataflow), TEEDataflowAttestedPassthrough)
		}
		// A hosted image API. Same bar as the text route: the node must
		// CONFIRM its zero-retention per response.
		if !cfg.ImageLLM.RequiresZeroDataRetention() {
			// And the same split, for the same reason — an operator who
			// can see the node pinning provider.zdr on this route reads
			// the generic message as a technicality whichever route they
			// hit it on. Clause 2 carries why a real pin is still not
			// enough; this is the image twin, not a second policy.
			if cfg.ImageLLM.OpenAI.EnforcesUpstreamPrivacy() {
				return fmt.Errorf("tee.dataflow=%q also constrains the image route, and image_llm.openai.base_url %q is a broker: whatever the node pins on the request, the broker reads the prompt too, its own retention is a separate account-level setting no API exposes, and nothing here can tell whether either was honoured — so a zs_image_* call would leave the CVM for a party the posture cannot name. See the text-route refusal for the full reasoning",
					dataflow, cfg.ImageLLM.OpenAI.BaseURL)
			}
			return fmt.Errorf("tee.dataflow=%q also constrains the image route: image_llm.openai.base_url %q has no confirmed zero-data-retention, so a zs_image_* tool call would leave the CVM for an upstream the posture does not name",
				dataflow, cfg.ImageLLM.OpenAI.BaseURL)
		}
		// Same transport bar as the text route's clause 1b: the confirmation
		// above is a response header, and over plain http anyone on the
		// host's network can send it.
		if _, ok := inject.HTTPSUpstreamHost(cfg.ImageLLM.OpenAI.BaseURL); !ok {
			return fmt.Errorf("tee.dataflow=%q also constrains the image route: image_llm.openai.base_url %q must be an https URL with a plain host name and no userinfo, or its zero-retention confirmation could come from anyone on the host's network",
				dataflow, cfg.ImageLLM.OpenAI.BaseURL)
		}
		// The posture names this URL too (image_upstream_base_url), so it
		// takes the text route's UTF-8 rule for the same reason.
		if !utf8.ValidString(cfg.ImageLLM.OpenAI.BaseURL) {
			return fmt.Errorf("tee.dataflow=%q also constrains the image route: image_llm.openai.base_url must be valid UTF-8 — it is hashed into the attested posture", dataflow)
		}
		return nil

	default:
		// A runtime backend (comfyui / comfyui_cloud). Legal only when
		// it is on this box — then the prompt never leaves the CVM and
		// there is nothing to name. isLoopbackBackend is the same
		// predicate the retention ladder uses, and it is deliberately
		// strict: a host that does not parse, or does not resolve to a
		// loopback literal, is NOT loopback, because overstating
		// locality is the direction that breaks the claim.
		//
		// THE URL COMES FROM THE PROVIDER'S OWN BLOCK. comfyui_cloud
		// reads image_llm.comfyui_cloud.base_url, so reading the
		// comfyui block for it compared an empty string (never
		// loopback — correct by luck) and then printed `at ""` in the
		// refusal, naming no host at all.
		base := imageBackendBaseURL(&cfg.ImageLLM)
		if isLoopbackBackend(cfg.ImageLLM.Provider, base) {
			return nil
		}
		return fmt.Errorf("tee.dataflow=%q also constrains the image route: image_llm.provider=%q at %q is not on this machine, so a zs_image_* tool call would leave the CVM — %s. Run it inside the CVM (a loopback base_url) or drop the image route",
			dataflow, cfg.ImageLLM.Provider, base, teeEgressClaim(dataflow))
	}
}

// validateLocalLLM enforces the current invariants for the local
// llama.cpp provider. See node/internal/llm/LOCAL_PROVIDER.md for the
// scope (single model, no /v1/responses, no HuggingFace).
// Multi-model support (max_loaded > 1) is a planned follow-up; v1 rejects
// configs that declare more than one model so operators don't write
// YAML that lies about runtime behavior.
//
// Stat-checks the binary and model file at startup so a typo or stale
// path fails the boot rather than the first request.
//
// zs.models[<id>].context is optional for local-provider models:
// the catalog's per-model context_window is surfaced via
// LocalLlamaProvider.DiscoveredModels and used as the reserve-time
// ceiling. Operators only need to add a `context` sub-block under the
// model's entry when they want to cap *below* the catalog value
// (defense-in-depth lever) — when present, the override wins.
func validateLocalLLM(cfg *Config) error {
	lc := &cfg.LLM.Local
	if lc.BinaryPath == "" {
		return fmt.Errorf("llm.local.binary_path is required for provider=local (set in config or via NODE_LLM_LOCAL_BINARY_PATH)")
	}
	if _, err := os.Stat(lc.BinaryPath); err != nil {
		return fmt.Errorf("llm.local.binary_path: %w (install llama.cpp; on macOS: brew install llama.cpp and set binary_path: /opt/homebrew/bin/llama-server)", err)
	}
	if lc.MaxLoaded == 0 {
		lc.MaxLoaded = 1
	}
	if lc.MaxLoaded != 1 {
		return fmt.Errorf("llm.local.max_loaded must be 1 in this release (multi-instance router is the next slice; see node/internal/llm/LOCAL_PROVIDER.md)")
	}
	if lc.StartupTimeout <= 0 {
		lc.StartupTimeout = 60 * time.Second
	}
	if lc.Host == "" {
		lc.Host = "127.0.0.1"
	}
	if lc.Port < 0 || lc.Port > 65535 {
		return fmt.Errorf("llm.local.port must be in [0, 65535], got %d", lc.Port)
	}
	if lc.ParallelSlots < 0 {
		return fmt.Errorf("llm.local.parallel_slots must be >= 0 (0 = auto from zs.max_active_tickets), got %d", lc.ParallelSlots)
	}
	if len(lc.Models) == 0 {
		return fmt.Errorf("llm.local.models must declare exactly one model (multi-model routing is the next slice; see node/internal/llm/LOCAL_PROVIDER.md)")
	}
	if len(lc.Models) > 1 {
		return fmt.Errorf("llm.local.models declares %d models; this release supports exactly one (multi-model routing is the next slice; see node/internal/llm/LOCAL_PROVIDER.md)", len(lc.Models))
	}
	m := &lc.Models[0]
	if m.ID == "" {
		return fmt.Errorf("llm.local.models[0].id is required")
	}
	if m.ModelPath == "" {
		return fmt.Errorf("llm.local.models[0].model_path is required (path to a GGUF file on disk)")
	}
	if _, err := os.Stat(m.ModelPath); err != nil {
		return fmt.Errorf("llm.local.models[0].model_path: %w", err)
	}
	if m.ContextWindow == 0 {
		return fmt.Errorf("llm.local.models[0].context_window is required (token capacity of the GGUF, e.g. 4096 / 32768 / 131072)")
	}
	if m.GPULayers < 0 {
		return fmt.Errorf("llm.local.models[0].gpu_layers must be >= 0 (0 = CPU only)")
	}
	if m.Threads < 0 {
		return fmt.Errorf("llm.local.models[0].threads must be >= 0 (0 = llama-server default)")
	}
	for _, a := range m.ExtraArgs {
		// Strip any "=value" suffix so "--parallel=4" matches "--parallel".
		flag := a
		if i := strings.IndexByte(flag, '='); i >= 0 {
			flag = flag[:i]
		}
		switch flag {
		case "--parallel", "-np", "--cont-batching":
			return fmt.Errorf("llm.local.models[0].extra_args contains %q: parallel/cont-batching flags are derived from llm.local.parallel_slots — remove the explicit flag, or set parallel_slots to opt out of the auto value", a)
		case "-c", "--ctx-size", "--ctx_size":
			// llama-server takes the last occurrence of -c, so a stray
			// -c here would silently override the supervisor's
			// (context_window * parallel_slots) computation and break
			// the per-session-context contract.
			return fmt.Errorf("llm.local.models[0].extra_args contains %q: context-size is derived from context_window × parallel_slots — set context_window instead", a)
		}
	}
	// Sanity-cap the resolved KV cache budget. Auto-derivation
	// multiplies context_window by max_active_tickets; with normal
	// values (e.g. 32k × 16 = 524288) this can blow past llama.cpp's
	// memory budget without warning. Refuse to start above
	// maxResolvedKVCtx so a misconfig dies at config time, not on
	// first request. Operators who genuinely need more must lower
	// max_active_tickets or context_window.
	resolved := lc.ResolveParallelSlots(cfg.AdmittedTickets())
	// uint64 overflow guard: m.ContextWindow > maxUint64 / slots ⇒ overflow.
	if resolved > 0 && m.ContextWindow > math.MaxUint64/uint64(resolved) {
		return fmt.Errorf("llm.local: context_window (%d) × parallel_slots (%d) overflows uint64; lower one of the two values",
			m.ContextWindow, resolved)
	}
	totalKV := m.ContextWindow * uint64(resolved)
	if totalKV > maxResolvedKVCtx {
		return fmt.Errorf("llm.local: resolved KV cache budget context_window (%d) × parallel_slots (%d) = %d tokens exceeds the %d-token sanity ceiling — lower context_window or zs.max_active_tickets, or set llm.local.parallel_slots explicitly to a smaller value",
			m.ContextWindow, resolved, totalKV, uint64(maxResolvedKVCtx))
	}
	return nil
}

// maxResolvedKVCtx is the upper bound on the supervisor's `-c` value
// (context_window × parallel_slots). Set at 4M tokens — well above any
// realistic single-node deployment (32k × 128 slots, or 131k × 32) and
// well below an obvious-misconfig blast radius. Operators who outgrow
// this are running a multi-node setup that wants its own architecture
// rather than a bigger ceiling.
const maxResolvedKVCtx uint64 = 4 * 1024 * 1024

// validateVertexAILLM enforces the Vertex AI provider invariants.
// project + location come from the GCP environment the operator points
// at; the catalog is operator-declared so /v1/models output and the
// hayai sizing ceiling stay aligned. ADC is fetched lazily by the
// provider — validate doesn't try the network so a config-only check
// (e.g. unit tests, `node validate`) doesn't require a credential.
//
// A model id missing from zs.models[<id>].context is logged as a
// warning rather than rejected — same posture as the local provider.
func validateVertexAILLM(cfg *Config) error {
	vc := &cfg.LLM.VertexAI
	if vc.Project == "" {
		return fmt.Errorf("llm.vertexai.project is required for provider=vertexai (set in config or via NODE_LLM_VERTEXAI_PROJECT)")
	}
	if vc.Location == "" {
		return fmt.Errorf("llm.vertexai.location is required for provider=vertexai (e.g. us-central1; set in config or via NODE_LLM_VERTEXAI_LOCATION)")
	}
	if vc.Endpoint != "" {
		if !strings.HasPrefix(vc.Endpoint, "http://") && !strings.HasPrefix(vc.Endpoint, "https://") {
			return fmt.Errorf("llm.vertexai.endpoint must start with http:// or https://")
		}
	}
	if len(vc.Models) == 0 {
		return fmt.Errorf("llm.vertexai.models must declare at least one model (e.g. id: google/gemini-2.5-flash)")
	}
	for i, m := range vc.Models {
		if m.ID == "" {
			return fmt.Errorf("llm.vertexai.models[%d].id is required", i)
		}
		if m.ContextWindow == 0 {
			return fmt.Errorf("llm.vertexai.models[%d].context_window is required (token capacity)", i)
		}
		if _, ok := cfg.Zs.ModelContextFor(m.ID); !ok {
			cfg.diag(slog.LevelWarn, "llm.vertexai: model id has no zs.models[].context entry; reserve-time sizing ceiling will default to unbounded for this model",
				slog.String("model_id", m.ID),
				slog.Uint64("declared_context_window", m.ContextWindow))
		}
	}
	return nil
}

// defaultMempoolPollTimeout / defaultMempoolPollInterval bound the
// admission-side mempool watcher's retry loop. Two blocks of localnet
// headroom + 1s slack covers the sub-second gap between the proxy's
// SendRawTransactionGroup and the pool becoming visible in
// PendingTransactions.
//
// The two constants are sized against different things, so don't tune them
// as a pair. The timeout is a correctness bound — how long propagation is
// allowed to take before admission gives up. The interval is pure latency:
// the first check is immediate, so a miss costs a full interval of dead time
// sitting directly in front of inference, inside the caller's
// time-to-first-token. 100ms keeps that quantum small while still capping
// poll volume at timeout/interval = 50 algod calls for the pathological case
// (and one or two for the overwhelmingly common one, where the open() is
// already visible).
const (
	defaultMempoolPollTimeout  = 5 * time.Second
	defaultMempoolPollInterval = 100 * time.Millisecond
)

// validatePricingRates checks a resolved USD-per-1M rate pair: each
// side must be >= 0 (0 = that side is free), and neither may exceed the
// $1000/1M sanity ceiling — ~13x the most expensive frontier output
// rate (Anthropic Opus, $75/1M output) as of 2026, so a value above it
// is almost certainly an operator confusing per-1K with per-1M (an old
// USD/1K config dropped in unchanged would be 1000x too high here) or
// per-token with per-1M. `field` names the YAML location for the error.
func validatePricingRates(field string, p ResolvedPricing) error {
	if p.InputRate < 0 || p.OutputRate < 0 || p.CacheReadRate < 0 {
		return fmt.Errorf("%s: input_rate, output_rate, and cache_read_rate must be >= 0 (USD per 1,000,000 tokens)", field)
	}
	if p.InputRate > 1000.0 || p.OutputRate > 1000.0 || p.CacheReadRate > 1000.0 {
		return fmt.Errorf("%s: rates > 1000.0 USD/1M tokens rejected as likely unit confusion; rates are USD per 1,000,000 tokens (e.g. 0.15 for $0.15/1M)", field)
	}
	// A cache read is a discount on the input rate — SPEC §3a's charge formula
	// and max_price derivation both rely on cache_read_rate <= input_rate. An
	// unset cache_read_rate has already collapsed to input_rate here (equal, so
	// it passes); only an explicit value above input_rate trips this. Fail loud
	// at startup rather than silently non-discount. (A cache-WRITE rate that
	// exceeds input_rate is a future feature, not supported yet.)
	if p.CacheReadRate > p.InputRate {
		return fmt.Errorf("%s: cache_read_rate (%v) must be <= input_rate (%v); a cache read is a discount on the input rate (a cache-write rate above input_rate is a future feature, not supported yet)", field, p.CacheReadRate, p.InputRate)
	}
	return nil
}

// validateLongContextPricing checks a model's optional long_context (high) pricing
// tier against its base rates. A tier must be a coherent surcharge: a positive
// threshold, both high input/output rates present and >= their base counterparts,
// the high cache-read rate (if set) a discount on the high input rate (the same
// in-tier invariant validatePricingRates enforces on the base), and never on a
// fully-free model (both base rates 0 — there is nothing to surcharge). `p` must be
// a fully-specified (non-placeholder) pricing block; a placeholder carrying a
// long_context is rejected separately at the call site. Absent tier ⇒ nil (flat).
func validateLongContextPricing(field string, p ModelPricing) error {
	if p.LongContext == nil {
		return nil
	}
	lc := p.LongContext
	if lc.ThresholdTokens == 0 {
		return fmt.Errorf("%s.long_context: threshold_tokens must be > 0 (the prompt-token count at/above which the high tier applies)", field)
	}
	if lc.InputRate == nil || lc.OutputRate == nil {
		return fmt.Errorf("%s.long_context: both input_rate and output_rate are required (USD per 1,000,000 tokens)", field)
	}
	r := p.resolved()
	// A surcharge on a fully-free model is meaningless — there is no base rate to
	// step up from, and the model is advertised free.
	if r.InputRate == 0 && r.OutputRate == 0 {
		return fmt.Errorf("%s.long_context: not allowed on a free model (base input_rate and output_rate are both 0); a long-context surcharge needs a base rate to step up from", field)
	}
	// The high tier is its own rate set: sanity-bound it and enforce the in-tier
	// cache-read <= input invariant, exactly like the base.
	high := ResolvedPricing{InputRate: r.LongContextInputRate, OutputRate: r.LongContextOutputRate, CacheReadRate: r.LongContextCacheReadRate}
	if err := validatePricingRates(field+".long_context", high); err != nil {
		return err
	}
	// A tier is a surcharge, not a discount: the high rates must be >= the base.
	if r.LongContextInputRate < r.InputRate {
		return fmt.Errorf("%s.long_context: input_rate (%v) must be >= the base input_rate (%v); the long-context tier is a surcharge, not a discount", field, r.LongContextInputRate, r.InputRate)
	}
	if r.LongContextOutputRate < r.OutputRate {
		return fmt.Errorf("%s.long_context: output_rate (%v) must be >= the base output_rate (%v); the long-context tier is a surcharge, not a discount", field, r.LongContextOutputRate, r.OutputRate)
	}
	// A base cache-read discount cannot be explicitly thrown away in the high tier.
	// An UNSET high cache_read_rate is fine — resolved() carries the base discount
	// forward, scaled by the input rate's step-up — so this only fires when the
	// operator wrote a high rate that is not a discount. Two reasons it's refused,
	// both about what gets ADVERTISED rather than what gets billed:
	//
	//   - Rollover. Either rate is only advertised when it is a strict discount on
	//     its own tier's input rate. Base-discounted + high-undiscounted therefore
	//     publishes cache_read_rate_usd_per_1m but omits the high one, so a
	//     payer-side verifier that predates the tier bounds a high-tier ticket's
	//     cache-read rate against base x RateMaxMultiple and refuses every one of
	//     them — the operator drops out of the candidate pool until the whole fleet
	//     upgrades. (The input/output rates survive that verifier only because an
	//     exactly-2x surcharge lands on the boundary; a discounted cache leg has no
	//     such coincidence.)
	//   - Bound coverage. With no high-tier rate advertised there is nothing for
	//     cache_read_bound to check in the high tier, so a node advertising a
	//     generous base discount could bill cached reads at the full high input
	//     rate with only cache_read_discount (<= input_rate) left holding it.
	//
	// Every real tiered pricing sheet discounts cached reads in both tiers (xAI's
	// high tier is a straight 2x of the base cache rate), so there is no legitimate
	// config this blocks. A model with no base discount is unaffected.
	if lc.CacheReadRate != nil && r.CacheReadRate < r.InputRate && r.LongContextCacheReadRate >= r.LongContextInputRate {
		return fmt.Errorf("%s.long_context: cache_read_rate (%v) must be below the high input_rate (%v) when the base tier discounts cached reads (base cache_read_rate %v < base input_rate %v) — an undiscounted high-tier rate is never advertised, so payers still running a pre-tier verifier reject every long-context ticket from this node. Omit it to carry the base discount forward automatically",
			field, r.LongContextCacheReadRate, r.LongContextInputRate, r.CacheReadRate, r.InputRate)
	}
	return nil
}

// validateOpenAIRetry checks and backfills the llm.openai.* transient-retry
// knobs. A partial override (e.g. an operator who set only max_retries via
// env) gets the remaining delays filled from defaults so a single knob can't
// produce a zero-delay hot loop. Ceilings (maxLLMRetries / maxLLMRetryTotalCap)
// keep the "conservative budget" intent — an operator can tune the cadence but
// not turn it into an unbounded stall. retry_total_cap always applies (0 is
// backfilled to the default, never treated as "uncapped").
func validateOpenAIRetry(o *OpenAIConfig) error {
	if o.MaxRetries < 0 {
		return fmt.Errorf("llm.openai.max_retries must be >= 0")
	}
	if o.MaxRetries > maxLLMRetries {
		return fmt.Errorf("llm.openai.max_retries must be <= %d", maxLLMRetries)
	}
	if o.RetryBaseDelay < 0 || o.RetryMaxDelay < 0 || o.RetryTotalCap < 0 {
		return fmt.Errorf("llm.openai retry delays must be >= 0")
	}
	if o.RetryBaseDelay == 0 {
		o.RetryBaseDelay = defaultLLMRetryBaseDelay
	}
	if o.RetryMaxDelay == 0 {
		o.RetryMaxDelay = defaultLLMRetryMaxDelay
	}
	if o.RetryTotalCap == 0 {
		o.RetryTotalCap = defaultLLMRetryTotalCap
	}
	if o.RetryMaxDelay < o.RetryBaseDelay {
		return fmt.Errorf("llm.openai.retry_max_delay (%s) must be >= retry_base_delay (%s)", o.RetryMaxDelay, o.RetryBaseDelay)
	}
	if o.RetryTotalCap > maxLLMRetryTotalCap {
		return fmt.Errorf("llm.openai.retry_total_cap must be <= %s", maxLLMRetryTotalCap)
	}
	return nil
}

// validateOracleConfig enforces the ALGO/USD oracle invariants that
// the reserve endpoint relies on.
// validateLLMHealthCheck enforces the upstream-health-probe knobs.
// Zero/negative values for Interval and Timeout are filled with the
// defaults (the YAML surface lets an operator override one knob
// without re-specifying the others); a too-tight Interval is floored
// rather than rejected; a Timeout that meets or exceeds Interval is a
// misconfiguration (the probe would never get to run on cadence) and
// is rejected. FailureThreshold < 1 is clamped to 1 ("down on the
// first failed probe" is a legitimate, more-aggressive setting).
func validateLLMHealthCheck(h *HealthCheckConfig) error {
	if h.Interval <= 0 {
		h.Interval = defaultLLMHealthCheckInterval
	}
	if h.Timeout <= 0 {
		h.Timeout = defaultLLMHealthCheckTimeout
	}
	requestedInterval := h.Interval
	if h.Interval < minLLMHealthCheckInterval {
		h.Interval = minLLMHealthCheckInterval
	}
	if h.Timeout >= h.Interval {
		if requestedInterval != h.Interval {
			return fmt.Errorf("llm.health_check.timeout (%s) must be less than llm.health_check.interval (you set %s, floored to the %s minimum)", h.Timeout, requestedInterval, h.Interval)
		}
		return fmt.Errorf("llm.health_check.timeout (%s) must be less than llm.health_check.interval (%s)", h.Timeout, h.Interval)
	}
	if h.FailureThreshold < 1 {
		h.FailureThreshold = 1
	}
	return nil
}

func validateOracleConfig(o *OracleConfig) error {
	if o.Source != "coingecko" {
		return fmt.Errorf("zs.oracle.source must be \"coingecko\" (got %q); additional sources will be added later", o.Source)
	}
	if o.RefreshInterval <= 0 {
		return fmt.Errorf("zs.oracle.refresh_interval must be > 0")
	}
	if o.MaxStaleness <= o.RefreshInterval {
		return fmt.Errorf("zs.oracle.max_staleness (%s) must be greater than refresh_interval (%s)", o.MaxStaleness, o.RefreshInterval)
	}
	if o.MinAlgoUSD <= 0 {
		return fmt.Errorf("zs.oracle.min_algo_usd must be > 0 (guards against an oracle returning a near-zero price that would explode the microAlgo rate)")
	}
	if o.HTTPTimeout <= 0 {
		return fmt.Errorf("zs.oracle.http_timeout must be > 0")
	}
	return nil
}

// minSigningBalancePollInterval floors an over-eager balance poll cadence. The
// reading is advisory (it never gates serving), so polling on-chain every few
// seconds is almost certainly a unit typo ("5s" for "5m") that would needlessly
// load algod — bump it up rather than honor it.
const minSigningBalancePollInterval = 30 * time.Second

// validateSigningBalanceConfig sanity-bounds the hot signing-address balance
// poller (advisory /metrics gauge + low-balance WARN). PollInterval == 0
// disables the poller (handled in main.go) and is valid; negatives are a typo
// and rejected; a positive-but-too-tight cadence is floored rather than
// rejected (mirrors validateLLMHealthCheck). Timeout/WarnBelowAlgos == 0 each
// disable a sub-feature (default timeout / no WARN); negatives are rejected.
func validateSigningBalanceConfig(sb *SigningBalanceConfig) error {
	if sb.PollInterval < 0 {
		return fmt.Errorf("zs.signing_balance.poll_interval (%s) must be >= 0 (0 disables the poller)", sb.PollInterval)
	}
	if sb.Timeout < 0 {
		return fmt.Errorf("zs.signing_balance.timeout (%s) must be >= 0 (0 falls back to the 10s default)", sb.Timeout)
	}
	if sb.WarnBelowAlgos < 0 {
		return fmt.Errorf("zs.signing_balance.warn_below_algos (%v) must be >= 0 (0 disables the low-balance WARN; the gauge stays)", sb.WarnBelowAlgos)
	}
	if sb.WarnBelowSOL < 0 {
		return fmt.Errorf("zs.signing_balance.warn_below_sol (%v) must be >= 0 (0 disables the low-balance WARN; the gauge stays)", sb.WarnBelowSOL)
	}
	if sb.PollInterval > 0 && sb.PollInterval < minSigningBalancePollInterval {
		sb.PollInterval = minSigningBalancePollInterval
	}
	return nil
}

// maxMinChargeOutputTokens / maxMinChargeAlgoTxns are unit-confusion
// guards on zs.min_charge. Both are far above any sane setting (the
// token component defaults to 1000 and tops out at a realistic max
// per-turn output; the µALGO component's recommended value is 7), so a
// value past these almost certainly means the operator pasted the
// wrong number — reject at startup rather than escrow an absurd
// max_price or 400 every reserve on a ceilMulDiv overflow.
const (
	maxMinChargeOutputTokens uint64 = 1_000_000
	maxMinChargeAlgoTxns     uint64 = 1_000
)

// validateMinChargeConfig sanity-bounds the per-request minimum-charge
// knobs (SPEC.md §3a "Minimum charge"). 0 is valid for either field
// (disables that component); the ceilings catch unit confusion. No
// other coupling to enforce — a zero/non-zero mix is fine, free models
// bypass the floor at reserve regardless, and an unhealthy oracle just
// zeroes the µALGO component for that cycle.
func validateMinChargeConfig(mc *MinChargeConfig) error {
	if mc.OutputTokens > maxMinChargeOutputTokens {
		return fmt.Errorf("zs.min_charge.output_tokens (%d) is implausibly large (max %d); it is a token count, not microUSDC — set 0 to disable the component or e.g. 1000 for the default floor", mc.OutputTokens, maxMinChargeOutputTokens)
	}
	if mc.AlgoTxns > maxMinChargeAlgoTxns {
		return fmt.Errorf("zs.min_charge.algo_txns (%d) is implausibly large (max %d); it is a count of minTxnFee units (~1000 µALGO each), not µALGO or microUSDC — set 0 to disable or e.g. 7 to recover the open()+settle() fee burden", mc.AlgoTxns, maxMinChargeAlgoTxns)
	}
	return nil
}

// validateBuiltinTools enforces the built-in tools config invariants
// the handler and tool implementations rely on. Zero/negative values
// are filled with defaults rather than rejected: the YAML surface is
// designed so operators can turn a tool off without re-specifying all
// of its knobs, and a default is always safer than a zero-limit.
func validateBuiltinTools(bt *BuiltinToolsConfig) error {
	if bt.MaxIterations <= 0 {
		bt.MaxIterations = 20
	}
	if bt.MaxIterations > 20 {
		bt.MaxIterations = 20
	}
	if bt.MaxStalledIterations <= 0 {
		bt.MaxStalledIterations = 3
	}
	if bt.MaxStalledIterations > 10 {
		bt.MaxStalledIterations = 10
	}
	// Per-tool knobs: reject enum typos so misconfiguration shows up
	// at startup, not mid-request.
	if err := validateSafeSearchIfSet(bt.WebSearch.SafeSearch, "zs.builtin_tools.web_search.safe_search"); err != nil {
		return err
	}
	if err := validateSafeSearchIfSet(bt.ImageSearch.SafeSearch, "zs.builtin_tools.image_search.safe_search"); err != nil {
		return err
	}
	// max_results / max_bytes / timeouts: zero means "use package
	// default at construction time", which is the intended ergonomic.
	// Negative values are nonsensical — reject them.
	if bt.WebSearch.MaxResults < 0 {
		return fmt.Errorf("zs.builtin_tools.web_search.max_results must be >= 0")
	}
	if bt.ImageSearch.MaxResults < 0 {
		return fmt.Errorf("zs.builtin_tools.image_search.max_results must be >= 0")
	}
	if bt.WebRead.MaxBytes < 0 {
		return fmt.Errorf("zs.builtin_tools.web_read.max_bytes must be >= 0")
	}
	if bt.WebRead.MaxDownload < 0 {
		return fmt.Errorf("zs.builtin_tools.web_read.max_download must be >= 0")
	}
	if bt.WebRead.MaxConcurrent < 0 {
		return fmt.Errorf("zs.builtin_tools.web_read.max_concurrent must be >= 0")
	}
	// A download cap below the output cap can never be satisfied: the tool
	// would refuse any page big enough to fill the markdown budget.
	//
	// Compare EFFECTIVE values, not the raw ones. defaults() pre-populates both
	// fields and yaml.Unmarshal lands on top, so an omitted key already holds
	// its default here — a raw 0 means the operator wrote `max_download: 0`
	// deliberately, which webread.New then maps back to the package default. So
	// the zero case is the *explicit* one, not the omitted one, and skipping it
	// would let `max_bytes: 10000000` + `max_download: 0` pass validation and
	// then refuse every read at runtime.
	effDownload := bt.WebRead.MaxDownload
	if effDownload <= 0 {
		effDownload = webread.DefaultMaxDownload
	}
	effBytes := bt.WebRead.MaxBytes
	if effBytes <= 0 {
		effBytes = webread.DefaultMaxBytes
	}
	if effDownload < effBytes {
		return fmt.Errorf("zs.builtin_tools.web_read.max_download (%d) must be >= max_bytes (%d)",
			effDownload, effBytes)
	}
	// Favicons: same ergonomic as above — zero means "package default at
	// construction time", negative is nonsense.
	if bt.Favicons.MaxBytes < 0 {
		return fmt.Errorf("zs.builtin_tools.favicons.max_bytes must be >= 0")
	}
	if bt.Favicons.CacheMaxBytes < 0 {
		return fmt.Errorf("zs.builtin_tools.favicons.cache_max_bytes must be >= 0")
	}
	if bt.Favicons.Timeout < 0 {
		return fmt.Errorf("zs.builtin_tools.favicons.timeout must be >= 0")
	}
	if bt.Favicons.CacheTTL < 0 {
		return fmt.Errorf("zs.builtin_tools.favicons.cache_ttl must be >= 0")
	}
	return nil
}

// maxRateLimitBurst is the upper sanity bound on RateLimitBucket.Burst.
// 100_000 is well above any realistic public-node setup; values above
// this are almost always a typo (e.g. RPS pasted into the burst slot).
// Tracks the default ratelimit.LocalConfig.MaxKeys.
const maxRateLimitBurst = 100_000

// validateRateLimits enforces the per-bucket invariants. Either zero
// in (RPS, Burst) is treated as "disabled" rather than an error, so
// operators can turn off individual buckets without removing the
// block entirely. Negative or NaN values are rejected.
func validateRateLimits(c *RateLimitsConfig) error {
	if c.MaxKeys < 0 {
		return fmt.Errorf("zs.rate_limits.max_keys must be >= 0, got %d", c.MaxKeys)
	}
	if c.IdleEviction < 0 {
		return fmt.Errorf("zs.rate_limits.idle_eviction must be >= 0, got %v", c.IdleEviction)
	}
	for name, b := range map[string]RateLimitBucket{
		"reserve_per_ip":      c.ReservePerIP,
		"reserve_per_account": c.ReservePerAccount,
		"llm_per_ip":          c.LLMPerIP,
		"discovery_per_ip":    c.DiscoveryPerIP,
		"relay_per_ip":        c.RelayPerIP,
		"attestation_nonce":   c.AttestationNonce,
	} {
		if math.IsNaN(b.RPS) || math.IsInf(b.RPS, 0) || b.RPS < 0 {
			return fmt.Errorf("zs.rate_limits.%s.rps must be a finite >=0 value, got %v", name, b.RPS)
		}
		if b.Burst < 0 {
			return fmt.Errorf("zs.rate_limits.%s.burst must be >= 0, got %d", name, b.Burst)
		}
		// Ceiling: an absurdly large burst is almost certainly a typo
		// (e.g. RPS in the burst slot).
		if b.Burst > maxRateLimitBurst {
			return fmt.Errorf("zs.rate_limits.%s.burst %d exceeds %d; likely a typo", name, b.Burst, maxRateLimitBurst)
		}
	}
	return nil
}

func validateSafeSearchIfSet(v, field string) error {
	if v == "" {
		return nil
	}
	switch v {
	case "strict", "moderate", "off":
		return nil
	default:
		return fmt.Errorf("%s must be one of strict|moderate|off, got %q", field, v)
	}
}

// validateHayaiPayment enforces that algod is reachable when escrow_app_id is
// set. Mempool poll defaults are applied unconditionally. The top-level Algod
// block is the source of truth for algod creds — HayaiConfig does not
// re-declare endpoint/token fields to avoid drift.
// validateSelfEviction normalizes the self-eviction watchdog tunables. It
// never errors — the watchdog is a best-effort safety net, so an out-of-range
// interval/threshold falls back to the package default rather than failing
// startup. Whether the watchdog actually runs (escrow_app_id + operator_id
// present) is decided in main.go.
func validateSelfEviction(cfg *Config) {
	s := &cfg.Zs.SelfEviction
	if s.Interval <= 0 {
		s.Interval = eviction.DefaultSelfCheckInterval
	}
	if s.Threshold < 1 {
		s.Threshold = eviction.DefaultSelfCheckThreshold
	}
}

func validateHayaiPayment(cfg *Config) error {
	if cfg.Zs.MempoolPollTimeout == 0 {
		cfg.Zs.MempoolPollTimeout = defaultMempoolPollTimeout
	}
	if cfg.Zs.MempoolPollInterval == 0 {
		cfg.Zs.MempoolPollInterval = defaultMempoolPollInterval
	}
	if cfg.Zs.EscrowAppID == 0 {
		return nil
	}
	if cfg.Algod.ResolvedEndpoint == "" {
		return fmt.Errorf("algod.network or algod.endpoint is required when zs.escrow_app_id is set")
	}
	return nil
}
