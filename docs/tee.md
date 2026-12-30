# Confidential mode — running a Hay AI node inside a TEE

End-to-end reference for operators running a Hay AI node in **confidential
mode** — inside a hardware-attested CVM. A GPU is **not** part of that
definition: the mode that works today is CPU-only Intel TDX, and a GPU node
runs the same mode on a GPU host. NVIDIA GPU Confidential Computing belongs to
the `nvidia-cc-*` modes, which no verifier accepts yet (see the
implementation-status note below). This is the operator's hands-on companion
to [`TEE.md`](https://github.com/TxnLab/zerosignal/blob/main/TEE.md), which covers the protocol
threat model, the encryption walk, and the cryptographic guarantees in
detail.

If you are *not* running a confidential-mode node, this document does not
apply to you and the standard [`operator-guide.md`](./operator-guide.md)
covers everything you need.

> **Implementation status.** Two `tee.mode` values are wired in this build:
> **`dstack-tdx`** — real Intel TDX quotes via the dstack guest agent, with
> the runtime event log, the `app_compose` preimage and an Intel collateral
> set, verified end to end by both the proxy and the browser client (the
> [Phala Cloud / dstack](#phala-cloud--dstack) recipe) — and **`stub`**,
> deterministic well-formed-but-untrusted evidence for laptop dev.
> Selecting `nvidia-cc-tdx` or `nvidia-cc-snp` still fails the startup
> check with a "not yet implemented" error pointing at this file: NVIDIA
> EAT minting and AMD SEV-SNP reports land behind the same `Provider`
> interface (`node/internal/tee/`), so operator-facing configuration won't
> change when they ship. The Azure NCC and bare-metal SEV-SNP recipes below
> describe those future modes and cannot be verified by any relying party
> today.

## Table of contents

1. [When to enable](#when-to-enable)
2. [What confidential mode actually buys you](#what-confidential-mode-actually-buys-you)
3. [Hardware and platform requirements](#hardware-and-platform-requirements)
4. [Configuration](#configuration)
5. [Environment variables](#environment-variables)
6. [Hard rules and validation](#hard-rules-and-validation)
7. [Identity (the sealing key)](#identity-the-sealing-key)
8. [End-to-end validation with stub mode](#end-to-end-validation-with-stub-mode)
9. [Deployment recipes](#deployment-recipes)
   - [Common deployment pitfalls](#common-deployment-pitfalls)
   - [Phala Cloud / dstack](#phala-cloud--dstack) — **the path with a working verifier today**; step-by-step recipe in [`../deploy/dstack/README.md`](../deploy/dstack/README.md)
   - [Azure NCC H100 v5 (TDX + GPU CC)](#azure-ncc-h100-v5-tdx--gpu-cc)
   - [Bare-metal SEV-SNP and GCP H100](#bare-metal-sev-snp-and-gcp-h100)
10. [Verifying a deployment from outside the CVM](#verifying-a-deployment-from-outside-the-cvm)
11. [Day 2 — operations](#day-2--operations)
12. [Monitoring](#monitoring)
13. [Troubleshooting](#troubleshooting)
14. [Reference](#reference)

---

## When to enable

Enable confidential mode if **any** of the following is true:

- You want to advertise to clients that prompts and responses are
  cryptographically inaccessible to you, the operator. (Standard ZeroSignal
  protects the wire but trusts the operator with post-decrypt plaintext;
  see [SPEC.md §8](https://github.com/TxnLab/zerosignal/blob/main/SPEC.md).)
- You serve workloads under a regulatory regime (HIPAA, GDPR, financial
  data) that demands "operator cannot read content" as an attestable
  property, not a policy promise.
- A relying-party proxy in your network sets `X-Zs-Require-TEE` for
  sensitive traffic and you want to be in the routing pool for those
  requests. The header is a **boolean** — any non-empty value triggers the
  filter, and no value selects a mode — so the pool you join is the set of
  operators that proxy counts as attested (evidence verified, guest image
  and compose matched to a published release), which today means
  `dstack-tdx`. Setting it to `nvidia-cc` would not narrow the pool to GPU
  nodes; it would be the same filter spelled differently, over a pool that
  contains no `nvidia-cc-*` node because neither verifier accepts one.

Do **not** enable confidential mode if:

- You have no confidential host at all. There's no software-only fallback
  that delivers the security property — see
  [`TEE.md` §3](https://github.com/TxnLab/zerosignal/blob/main/TEE.md) for why. Note this is a CPU
  requirement (Intel TDX or AMD SEV-SNP); a **GPU** is required only for
  in-CVM inference, and `tee.mode: dstack-tdx` on a small CPU-only TDX
  instance is a supported deployment.
- You plan to forward prompts to a remote LLM provider **and** are unwilling
  to say so. Forwarding is supported —
  `tee.dataflow: attested_passthrough`, with the upstream named in the
  published posture block — but only to an upstream whose zero-retention the
  node confirms on every response, which today means xAI alone. Any other
  provider (OpenAI, Vertex AI, an operator's own declaration) still fails to
  start, by design.

## What confidential mode actually buys you

Short version: the relying party (proxy) gets cryptographic proof that
prompts are sealed to a public key whose private half lives **inside
attested hardware you cannot read**. Long version, with the full layered
encryption walk and threat model, lives in
[`TEE.md`](https://github.com/TxnLab/zerosignal/blob/main/TEE.md).

The operator-relevant takeaway:

- The age private key is minted **inside the CVM** — on every rotation
  (~20 min), not once at boot — and never exists outside CVM-encrypted
  memory. There is no `node.key`.
- **The proxy verifies a CPU quote, not a GPU one.** On `dstack-tdx`, the
  only mode with a verifier today, it checks your TDX quote against
  Intel's PCK chain, replays your event log against the hardware-signed
  RTMR3 to recover `compose-hash` and `os-image-hash`, validates the
  `app_compose` preimage against a published release skeleton, and
  confirms the `report_data` binding to the sealing key you advertise —
  all before it will seal anything to that key. **Your node's own GPU
  produces no evidence, and no payer verifies one**: the bundle's `gpu_eat`
  field has no producer and no consumer, and NRAS is never contacted.
  See the implementation-status callout at the top of this file. The one
  GPU check in this build is the node's own check of the GPUs behind a
  Tinfoil gateway (see [Tinfoil's gateway as the
  upstream](#tinfoils-gateway-as-the-upstream)).
- Your binary's measurement is part of the attestation. Modifying the
  zs-node code (e.g. to add prompt logging) changes the measurement
  and your attestation no longer matches the published reference build.
- **Where plaintext ends up is a declared, validated, published choice.**
  `tee.dataflow: sealed_local` (the default) means inference runs inside the
  CVM and the validator refuses to start with any `llm.provider` but `local`.
  `attested_passthrough` means the node decrypts inside the CVM and forwards
  to exactly one named upstream whose non-retention it collects evidence for —
  either a per-response header it confirms, or, with
  `tee.upstream_attestation`, an enclave it appraises. A real and weaker
  guarantee, which is why it has to be typed rather than reached by forgetting
  something. Either way the choice is inside the measurement and is published
  to payers as the `posture` block on `/v1/zs/attestation`.
- **With an attested upstream, say the number of enclaves rather than "nobody".**
  Plaintext then exists in three measured enclaves on three codebases — this CVM,
  the gateway's, and the model's GPU CVM — and on no operator's disk. That is
  stronger than any hosted API and it is not the `sealed_local` sentence. Four
  gaps stay open and belong in whatever you tell payers:
  - **Which model answered is not measured.** The gateway reports
    `model_weights_provenance: unknown` on every session.
  - **The engine build is measured but not vetted.**
    `serving_software_known_good: unknown` — and read that precisely: the model
    CVM's compose pins every image by digest, so the engine *cannot* change
    without moving `compose_hash`. What nobody attests is that this particular
    digest is a build anyone has reviewed.
  - **The GPU is genuine but its binding is unproven.** The attestation proves a
    real confidential-computing GPU; it does not prove that GPU is the one bound
    to the serving CPU enclave. That is Phala's own wording, not our gloss.
  - **Any root-shell env you accepted** appears in `carve_outs`, because it
    weakens "the measurement pins what runs" for that upstream.

  When you quote their claims, quote the **pair**. The vocabulary is
  `asserted` / `refuted` / `unknown` with a `source` of `hardware_proven`,
  `verifier_derived`, `provider_asserted` or `operator_asserted` — there is no
  "verified" status, so a bare `asserted` says nothing about *who* established
  it. Today `tee_attested` and `tcb_up_to_date` are `hardware_proven`, while
  `no_unattested_accelerators` and `os_known_good` are `verifier_derived`, i.e.
  the gateway's own judgment. Your node does not inherit the second one for the
  OS image: the boot gate re-derives it against this build's trusted set, so
  that claim is a cross-check rather than evidence.
  `no_unattested_accelerators` says that no GPU or NVSwitch attached to the
  enclave that sees the plaintext is outside a verified confidential-computing
  attestation, so a CPU-only machine asserts it too. Older gateways send this
  claim as `gpu_attested`.

What this does **not** mean:

- Metadata (ticket IDs, model names, token counts, latency) is still
  visible to you and to the proxy. Billing requires it.
- Side channels (timing, power, microarchitectural) are out of scope.
  Keep your CPU patched.
- Liveness is still under your control — you can refuse to serve, but
  you cannot read what you serve.

## Hardware and platform requirements

### CPU TEE

Either of:

| Platform | Minimum | Notes |
|---|---|---|
| **Intel TDX** | Sapphire Rapids (4th-gen Xeon) or newer | Most cloud confidential offerings (Azure NCC, GCP CC, Alibaba ECS Bare Metal) target TDX. |
| **AMD SEV-SNP** | EPYC Genoa (Zen 4) or Milan (Zen 3) | More common for self-hosted bare-metal CC. |

Earlier generations (Intel SGX, AMD SEV-ES) do **not** satisfy ZeroSignal's
TEE mode — the threat model requires whole-VM memory encryption and
attested measurement of the entire OS image, not just an enclave.

**CPU-only is a real deployment, not a degraded one.** `tee.mode: dstack-tdx`
on a `tdx.small` needs no GPU at all — under `attested_passthrough` the
inference happens at the named upstream, and what the CVM protects is the
decryption, the forwarding policy, and the sealing key. That is the path with
a working verifier today; everything in the GPU section below is for
`nvidia-cc-*`, which has none yet.

### GPU TEE

> **This section is the reference for `nvidia-cc-*`, which no verifier
> accepts yet — nothing here is a requirement for a deployment you can
> run today.** A GPU node today runs `tee.mode: dstack-tdx` on a GPU
> host, which asks for none of it: the evidence is CPU-TEE plus an
> engine measured by its image digest. `nvtrust` in particular is wired
> nowhere in this build.

NVIDIA Confidential Computing requires **H100, H200, or Blackwell
(B100/B200)**. A100 has no on-die security processor and is not
supported.

Note on H100/H200: CC mode firewalls the protected memory region and
encrypts PCIe transfers, but **HBM is not encrypted at rest on Hopper** —
confidentiality there rests on the board's physical security. See
[`TEE.md` §3.4](https://github.com/TxnLab/zerosignal/blob/main/TEE.md).

You also need:

- **NVIDIA driver ≥ 535** with CC support compiled in.
- The `nvtrust` SDK accessible to the node binary (used for GPU EAT
  generation) — **future; nothing in this build calls it.** Inside Phala /
  dstack this is bundled; on Azure NCC it ships in the confidential-VM image.
- A GPU bootstrapped in CC mode at provisioning time. CC mode is *not*
  toggleable per request — it's a host-level GPU configuration set
  before the CVM starts.

### Inference engine

Only under `tee.dataflow: sealed_local`. Under `attested_passthrough` there is
no engine in the CVM — that is the whole difference between the two rungs.

Inside the CVM you need a local inference engine — either:

- **`llama-server`** from llama.cpp (recommended for CPU-bound or
  small-GPU work). The supervised `LocalLlamaProvider` is what the node
  spawns; it's the same provider documented in
  [`../internal/llm/LOCAL_PROVIDER.md`](../internal/llm/LOCAL_PROVIDER.md).
- **vLLM** with `--enforce-eager` for production-scale serving on H100+.
  Eager mode is required because vLLM's CUDA-graph compilation does not
  yet work cleanly with GPU CC mode (~3–5% throughput hit; tracked
  upstream).

The node's [`LocalLlamaProvider`](../internal/llm/local.go) is the
default for v1. A vLLM-shaped sibling provider is on the roadmap and not
required for an initial deploy.

## Configuration

The whole confidential-mode opt-in lives under one new YAML block. Add
it to your `config.yaml` alongside the existing `zs:` and `llm:`
sections.

```yaml
tee:
  # mode: which confidential-computing platform this node is running on.
  # Values:
  #   none           - default; standard ZeroSignal trust model. Not TEE.
  #   stub           - dev only; produces a deterministic, well-formed-but-
  #                    untrusted evidence bundle. Useful for exercising the
  #                    pipeline (config gate, /v1/zs/attestation handler,
  #                    proxy verifier path, UI badge) on a developer laptop
  #                    without H100 hardware. Proxies REJECT stub evidence
  #                    unless opted in (allow_stub: true), and even then a
  #                    stub node is verified, never attested, so it receives
  #                    no X-Zs-Require-TEE traffic. Non-TEE traffic to the
  #                    same operator still routes normally — the gate is
  #                    per-request, not a blanket block.
  #   nvidia-cc-tdx  - Intel TDX host with NVIDIA GPU CC. Most cloud paths
  #                    (Azure NCC H100 v5, Alibaba CC bare-metal, GCP H100 CC).
  #                    NOTE: no verifier ships for this mode yet — a proxy
  #                    tags it verifier_not_implemented and will not route
  #                    X-Zs-Require-TEE traffic to it.
  #   nvidia-cc-snp  - AMD SEV-SNP host with NVIDIA GPU CC. Bare-metal /
  #                    self-hosted EPYC. Same verifier caveat.
  #   dstack-tdx     - CPU-only Intel TDX CVM managed by dstack (Phala Cloud
  #                    and self-hosted dstack). Carries no GPU evidence and
  #                    makes no NRAS call. This is the mode with a working
  #                    end-to-end verifier today.
  mode: dstack-tdx

  # dataflow: WHERE PLAINTEXT COMES TO REST relative to the attested
  # boundary. This is the gate; llm.provider is checked against it.
  #
  #   sealed_local          - DEFAULT. The node runs the weights itself,
  #                           inside the CVM. Requires llm.provider: local.
  #   attested_passthrough  - The node decrypts inside the CVM and forwards
  #                           to exactly ONE named upstream whose
  #                           zero-retention it confirms per response.
  #
  # The default is the stronger posture on purpose. If you set tee.mode
  # while pointed at a hosted API and forget this line, the node REFUSES
  # TO START rather than serving the weaker claim under the same badge.
  #
  # There is deliberately NO env override for this field. On dstack the
  # config is literal text in the measured compose while env values are
  # substituted after hashing and are therefore unmeasured — an override
  # would let a node run attested_passthrough behind a measurement that
  # says sealed_local.
  dataflow: sealed_local

  attestation:
    # nras_url: NVIDIA Remote Attestation Service endpoint. The proxy posts
    # the GPU EAT JWT here; the node references it for self-tests and for
    # its own /v1/zs/attestation freshness loop. Leave at the default
    # unless you're running a private attestation deployment.
    #
    # Required for the nvidia-cc-* modes ONLY. dstack-tdx mints its quote
    # from the local guest agent and makes no NRAS call, so it does not ask
    # for this — demanding it there would require an endpoint that is never
    # contacted.
    nras_url: https://nras.attestation.nvidia.com

    # refresh_interval: how often the node mints fresh attestation evidence.
    # The /v1/zs/attestation endpoint serves the cached bundle and
    # re-mints on this cadence in the background. Stale evidence
    # (older than 2x this interval) is served as 503 stale_attestation,
    # which causes the proxy to demote the operator out of the
    # TEE-eligible set until fresh evidence is available.
    refresh_interval: 1h

    # evidence_cache_path: where to persist the most recent evidence bundle
    # so a brief node bounce doesn't drop the operator out of the proxy's
    # verified set. MUST live on a CVM-encrypted volume — the bundle
    # contains the report_data binding to your node pubkey, and you don't
    # want the host operator to be able to read past evidence.
    evidence_cache_path: /var/lib/zs-node/attestation/last.json

    # pccs_url: where the node reads Intel's revocation and TCB collateral
    # from, to publish alongside its quote. Leave this alone unless you are
    # running a PCCS inside your own network.
    #
    # The collateral is a RESILIENCE feature, not a trust one, and the
    # difference decides how much this knob matters. Every document is
    # signed by Intel and re-checked against the verifier's own embedded
    # Intel root, so your node cannot influence a verdict by shipping them
    # — what it can do is let a payer still verify you while the public
    # PCCS is down or unreachable from their network. Verifiers fetch
    # their own copy first and fall back to yours.
    #
    # The default is Phala's mirror rather than Intel's own PCS because
    # browser payers cannot reach Intel's service at all (it serves no
    # CORS headers). Pointing this at a service your payers could not
    # themselves have read gains you nothing.
    #
    # A wrong or unreachable value is never fatal: the node logs a WARN
    # and publishes evidence without collateral, which is what every node
    # did before this field existed.
    pccs_url: https://pccs.phala.network

  # upstream_attestation: turn attested_passthrough from "one named
  # upstream I trust" into "one named upstream I CHECK".
  #
  # OMIT THIS BLOCK UNLESS YOUR UPSTREAM SPEAKS ACI/1 OR IS A TINFOIL
  # ROUTER. Without it, attested_passthrough accepts exactly one
  # upstream — xAI, whose zero-retention the node confirms from a
  # response header. With it, the node instead appraises the upstream's
  # own TEE quote at boot and sends every prompt over a TLS connection
  # pinned to the key that quote attests. Under aci/1 it also checks a
  # signed per-request receipt on every response; a Tinfoil router
  # issues none (see "A Tinfoil router as the upstream" below).
  #
  # Requires llm.provider: openai_passthrough. A locally-hosted runtime
  # publishes no attestation to appraise, and the node refuses to start
  # rather than failing at the first fetch with a network-shaped error.
  #
  # PHALA'S OWN GATEWAY IS REFUSED TODAY. On 2026-12-01 it ran
  # dstack-0.5.12, which is not a trusted image, keyed by a KMS outside
  # Phala's current one. An aci/1 node pointed at it fails at boot on the
  # OS image, and a running one revokes at its next refresh. It passes
  # again once Phala redeploys the gateway on a trusted image and KMS.
  #
  # upstream_attestation:
  #   # protocol: the verifier class. "aci/1" (Attested Confidential
  #   # Inference v1, Phala's gateway) or "tinfoil/v3" (a Tinfoil
  #   # router's V3 attestation document). Named for the protocol rather
  #   # than the vendor — a second provider that speaks one is config,
  #   # not a new build.
  #   protocol: aci/1
  #
  #   # require_model_repos: tinfoil/v3's version of the next field,
  #   # and refused under aci/1. The model enclaves the router may send
  #   # your models to, as "owner/name": each model's config-registry
  #   # project ("tinfoil-inference/<name>"), or its GitHub repository
  #   # for a model whose map entry names no project.
  #   # Required for the same reason: appraising the router says which
  #   # code reads the prompt first, and the router then picks a model
  #   # enclave from its own published map. The node reads that map
  #   # through the pinned connection at boot and at every refresh, and
  #   # refuses if any model you declare maps outside this list.
  #   # require_model_repos: ["tinfoil-inference/gpt-oss-120b"]
  #
  #   # require_upstream_providers: WHICH OF THE GATEWAY'S OWN UPSTREAMS
  #   # MAY SERVE YOUR MODELS. This is the field that decides who reads
  #   # the prompt, and there is no safe default — an ACI gateway is a
  #   # ROUTER, so verifying its enclave establishes which code read the
  #   # prompt FIRST, not which vendor ran the model. Measured on
  #   # inference.phala.com (2026-09-24): of 272 live sessions, 129 were
  #   # served by Phala's own GPU CVMs, 126 by Chutes, 16 by NEAR AI and
  #   # 1 by Tinfoil. The split moves with their upstream contracts and
  #   # with demand — read it live with
  #   # `curl -s https://inference.phala.com/v1/aci/sessions` — and an
  #   # admin can repoint an upstream at any time, which is why this is a
  #   # per-request pin and not a one-time survey. The node refuses to
  #   # start with this empty, and refuses at boot if any model you
  #   # declare may be routed outside the list. aci/1 only.
  #   require_upstream_providers: ["phala"]
  #
  #   # allow_root_backdoor_env: A CONCESSION, NOT A SETTING, AND
  #   # PHALA'S GATEWAY NEEDS NONE — LEAVE IT UNSET. aci/1 only: a
  #   # Tinfoil router is not a dstack CVM. dstack can be told
  #   # to write an operator-held SSH key into root's authorized_keys
  #   # inside the CVM, via one of three env names. Our own compose
  #   # policy refuses all three on our own nodes, and applies the same
  #   # rule to the upstream's compose for every name not listed here.
  #   # Phala's gateway declares none of them (measured 2026-10-21), so
  #   # with the list empty, a gateway that started declaring one is
  #   # refused at the next refresh rather than conceded to. Only the
  #   # GATEWAY's compose is appraised; the per-model GPU CVMs are
  #   # reached through its signed session documents, so nothing they
  #   # declare needs an entry here.
  #   #
  #   # The value is a list of env names, e.g. ["DSTACK_ROOT_PUBLIC_KEY"].
  #   #
  #   # What you are conceding: dstack measures env NAMES and not VALUES,
  #   # so the channel is visible and its USE is not — and RTMR3 records
  #   # boot rather than runtime, so somebody with that shell changes
  #   # what runs while every other check keeps passing. Naming one here
  #   # caps what a clean upstream appraisal means.
  #   #
  #   # It is config rather than a build constant precisely so it rides
  #   # your measured compose: a payer reading your app_compose sees
  #   # exactly which exception you allowed, and any name an appraisal
  #   # actually used is published on your evidence bundle as
  #   # `upstream_attestation.carve_outs`.
  #   # Only the three real dstack channels are accepted; anything else
  #   # is a startup error, so the list cannot overstate the concession.
  #   #
  #   # NAMING ONE IS NOT ENOUGH TO GET IT. The concession is honoured
  #   # only when the gateway's replayed `os-image-hash` is a guest image
  #   # whose filesystem was opened and found to contain no SSH server
  #   # and to start no console login — `attest.OSImagesWithoutSSHDaemon()`. The
  #   # reason is that the whole concession assumes the named channel is
  #   # the ONLY way in, and that is a claim about the image, not about
  #   # the env name. On any other image the exception is withheld and
  #   # the boot refuses, saying which image withheld it. Today only
  #   # `dstack-0.6.5` qualifies: `dstack-nvidia-0.5.12` and
  #   # `dstack-0.6.4` are trusted but have not been enumerated, so a
  #   # gateway on either gets the strict rule and cannot be conceded
  #   # to.
  #
  #   # refresh_interval: how often the upstream's attestation is
  #   # re-appraised from scratch. Default 15m — shorter than your own
  #   # 1h evidence cadence on purpose, because the gateway's routing
  #   # table is mutable at runtime behind an admin token.
  #   #
  #   # The lease never outlives the upstream keyset's own `not_after`
  #   # regardless of what you set. A refresh that CANNOT REACH the
  #   # gateway or Intel leaves the existing lease standing until that
  #   # expiry (no verdict was reached, so there is nothing to revoke);
  #   # a refresh that REFUSES revokes it immediately, and the node then
  #   # refuses every prompt-carrying request with
  #   # `upstream_attestation_required` (403) until a later refresh
  #   # passes. That refusal fires BEFORE the prompt is sent, on both the
  #   # streaming and non-streaming paths — a revoked appraisal is not
  #   # something the node serves through.
  #   refresh_interval: 15m
```

### Defaults

If you set `tee.mode` and nothing else, the defaults are:

| Field | Default |
|---|---|
| `tee.attestation.nras_url` | `https://nras.attestation.nvidia.com` |
| `tee.attestation.refresh_interval` | `1h` |
| `tee.attestation.evidence_cache_path` | unset — node mints fresh on every boot |
| `tee.attestation.pccs_url` | `https://pccs.phala.network` |
| `tee.upstream_attestation` | absent — no upstream appraisal; `dataflow: attested_passthrough` then has to stand on a confirmed-per-response upstream instead (xAI) |
| `tee.upstream_attestation.refresh_interval` | `15m` |

Production deployments should explicitly set `evidence_cache_path` to a
path inside the CVM-encrypted volume so a node restart does not cost
~10–30 seconds of "untrusted" routing time while the verifier waits for
fresh evidence.

A node serving both chains (`rails.solana`, see the operator guide's "Serving
both rails") publishes one bundle per chain from the same enclave, each bound
to that chain's sealing key, operator and node. The Solana side's bundle is at
`/sol/v1/zs/attestation`, and its cache sits beside the configured one with
`.solana` before the extension (`last.json` → `last.solana.json`).

Such a node needs two signing keys, and the dstack compose passes only
`OPERATOR_SIGNING_MNEMONIC` and `ZS_MNEMONIC_URLS` into the enclave. A third
variable would change the measured compose, so carry both keys in
`ZS_MNEMONIC_URLS` as `literal:` entries, whose values dstack encrypts and does
not measure:

```
ZS_MNEMONIC_URLS="algo=literal:word1 … word25,sol=literal:<12–24 words or a base58 secret key>"
```

A cloud-secret URL would need that cloud's credentials in the enclave, which the
compose doesn't pass either.

## Environment variables

Every YAML field has a `NODE_TEE_*` env override. Setting any of these
is equivalent to setting the corresponding field in YAML, except env
wins on conflict.

| Variable | Maps to |
|---|---|
| `NODE_TEE_MODE` | `tee.mode` |
| `NODE_TEE_ATTESTATION_NRAS_URL` | `tee.attestation.nras_url` |
| `NODE_TEE_ATTESTATION_REFRESH_INTERVAL` | `tee.attestation.refresh_interval` (Go duration: `1h`, `30m`, `15m`) |
| `NODE_TEE_ATTESTATION_EVIDENCE_CACHE_PATH` | `tee.attestation.evidence_cache_path` |
| `NODE_TEE_ATTESTATION_PCCS_URL` | `tee.attestation.pccs_url` |

**`tee.dataflow` is deliberately absent from that table.** On dstack the
config is literal text inside the measured compose, while environment values
are substituted after the compose is hashed and are therefore unmeasured. An
override would let an operator publish `sealed_local` in the measured
document and run `attested_passthrough` at runtime: a verifier reading the
measurement would confirm a node that keeps plaintext in the enclave, while
the running node forwarded it to a third party. The one setting that has to
be inside the measurement is the one that must not be settable beside it.

**`tee.upstream_attestation` is absent for the same reason, and one of its
fields makes the point sharper.** `allow_root_backdoor_env` is the exception
an operator takes to the upstream appraisal, and an exception the appraisal
used is republished in the attestation bundle as `carve_outs` precisely so a
payer can read it. An env
override would split those two: the measured compose would carry one carve-out
list and the running node would appraise against another, so the field a payer
consults to see what was waived would describe a policy the node did not
apply. `require_upstream_providers` fails the same way — it is the field
deciding who reads the prompt, so a node could publish `["phala"]` in the
measurement and boot against a gateway routing to anyone.

`NODE_CONFIG_YAML` is not a hole in that rule — it carries the *whole*
document, so it is the measured artifact rather than a per-field override,
and a verifier reads the same bytes the node loaded. What bounds the real
env channel is `allowed_envs`, which is itself measured.

### Configuring the inference engine (`zs-engine-config`)

The GPU `sealed_local` compose carries a third editable span: a top-level
`configs:` entry named `zs-engine-config`, mounted into the engine and pointed
at by `KRONK_POOL_MODEL_CONFIG_FILE`. Put per-model engine settings there —
`context-window`, `nseq-max`, `queue-depth`, `ngpu-layers`, `swa-full`,
`cache-type-k` / `-v`, `flash-attention`, `split-mode`.

Two properties make it worth the extra moving parts:

- **It is measured.** The body travels inside `app_compose` and is covered by
  `compose_hash`, so any payer can read exactly how you load the model. The
  alternative is the engine's default path on the weights volume, which is
  **not** measured — the same settings, invisible to everyone.
- **It is lifted from the skeleton.** Verifiers remove the body before hashing
  the release skeleton, exactly as they do for `NODE_CONFIG_YAML`, so sizing the
  engine for your own hardware does not stop you matching the published release.
  The *wiring* around it — the entry name, the mount target, the env var — is
  measured structure, so the engine cannot be redirected at an unmeasured file.

**Two keys are refused and the node will not start with them: `adapters` and
`template`.** A LoRA adapter or a replaced jinja chat template changes what the
model says while the weights digest keeps reporting a byte-perfect match against
its source repository — the weights chain reports the artifacts the runtime
loaded, and an adapter is not one of them. Payers enforce the same rule against
the measured document (`engine_config_key`), so a patched node that started
anyway would not be routed to. Everything about speed and capacity is yours.

The check deliberately over-refuses: it is a plain case-insensitive text match
over the block, not a YAML parse, so those two words are refused **anywhere** in
it — including inside a comment. That bluntness is the point. Recognising the
keys only in the positions a YAML mapping key can occupy meant enumerating YAML,
and every attempt leaked: `adapters : [x]` (a space before the colon),
`- adapters: [x]`, `[adapters: [x]]`, and `"\x61dapters":` are all valid ways to
write the same key. Only these two words are refused; every other engine setting
is unrestricted.

Two shape rules that produce confusing failures rather than clear ones:

- **The body must start with `version: 1` and nest models under `models:`.** It
  is the engine's own `model_config.yaml`, and on a file with no version key the
  engine rewrites it in place at startup to add one. The mount is read-only —
  deliberately, since a config the engine could rewrite would no longer be the
  config a payer measured — so the un-versioned shape fails on a write the
  engine's log does not explain. The shipped example is already in the
  upgraded shape; keep it that way.
- **Nothing validates your keys.** The engine parses this block with no
  unknown-key rejection, so a misspelled setting is ignored in silence and your
  tuning simply does not happen. Copy names exactly.

**Make your compose wait for the engine to be HEALTHY, not merely started.** The
shipped GPU compose uses `depends_on: {kronk: {condition: service_healthy}}`,
and a bare `depends_on: [kronk]` is not equivalent — it orders container start
only. Measured on an H200: the node reached the engine's weights-integrity
surface about 30 seconds before the engine's API was listening.

The node reads that surface during boot, and what it does with a failure depends
on the failure. A refused connection means the engine is not up yet, so it waits
and asks again — 6 retries backing off from 5s, **about 5 minutes** in total. A
non-2xx means the engine *answered* (on Kronk, the ordinary authorization-mode
gate), which is a permanent answer and is not retried. If the budget runs out,
the node advertises operator-declared weights only, with **no runtime
attestation for the rest of the process**, and logs a warning saying so.

So the retry is the backstop and `service_healthy` is the fix: the ordering
costs nothing, and the failure it prevents is silent everywhere else — every
other check still reports healthy on a node whose weights chain has quietly
degraded to the pre-feature state.

There are no env-only secrets in the TEE block — everything is safe to
commit to YAML, since the binding to your specific node identity comes
from the in-memory ephemeral sealing key (see
[Identity below](#identity-the-sealing-key))
and the attestation report itself, neither of which is configured here.

## Hard rules and validation

The node's config validator (`internal/config/config.go::validateTEE`)
enforces these at startup. Failing any of them causes the node to refuse
to start with a clear error.

**1. `sealed_local` requires an engine inside the CVM.**

Two shapes qualify, and the rule is about *where the engine runs*, not about
one provider name:

- `llm.provider: local` — the supervised `llama-server` child, measured as part
  of the node image itself. Legal under every TEE mode.
- A **terminal runtime on a loopback `base_url`** — `kronk`, `lmstudio`,
  `llamacpp` — running as a second, digest-pinned service in the *same measured
  deployment artifact*. Legal only under `dstack-tdx` (and `stub`, for
  development), because that is where a compose document covers the engine; see
  `deploy/dstack/docker-compose.gpu.yaml.example`.

`openai_passthrough` is refused **even on `127.0.0.1`**. An opaque
OpenAI-compatible endpoint on a local port may forward onward, and a local relay
to a hosted API is indistinguishable from a real local engine. That is not an
oversight to work around by pointing a passthrough at localhost.

Anything else results in:

```
tee.mode="dstack-tdx" with tee.dataflow="sealed_local" requires an engine
inside the CVM: llm.provider=local (the supervised LocalLlamaProvider,
node/internal/llm/local.go) or a terminal runtime on a loopback base_url
(lmstudio, llamacpp, kronk), pinned by digest as a service in this same
measured compose. Got llm.provider="openai_passthrough" at
"https://api.openai.com/v1", and forwarding plaintext there would leak the very
prompts the TEE is meant to seal. …
```

Since `sealed_local` is the **default**, this is what you get for setting
`tee.mode` and nothing else — which is the intended outcome. Forwarding
plaintext under a badge that says otherwise is worse than not forwarding.

**1b. Both dataflows also close the image route.**

`sealed_local` publishes `plaintext_terminates: in_enclave` and the
`tee_attested` retention tier, which is a claim about **destination** —
*nothing leaves the node* to answer the request. `image_llm` pointed at anything
that is not a loopback **runtime** backend (`comfyui`) falsifies it regardless
of where the text engine runs, so it is refused. A hosted image API is refused
under `sealed_local` *even when its zero-retention is confirmed*, because there
is no upstream in an `in_enclave` posture for it to be.

**1c. The built-in tools are not refused — they are the caller's choice.**

`zs_web_search`, `zs_web_read` and `zs_image_search` send prompt-derived content
to third parties, they **default on**, and a confidential node may serve them
under either dataflow.

The reason is worth having straight, because the argument for refusing them is a
good one: the posture is a static node-level claim with no shape in which to say
"…unless the caller enables a tool". That is right about the posture block and
answers the wrong question. A built-in tool exists for a request **only because
the caller listed it** in that request's `tools[]` — so a payer who omits it has
`in_enclave` guaranteed by the bytes they sealed and the admission tag that
commits to them, better evidence than anything you could advertise. Refusing the
tools would move that decision to you and leave a node with no `tee.mode` as the
only way to offer web search.

So the posture and the retention tier describe the **inference route**: where
this node sends the prompt in order to produce an answer. What you decide is
whether the option is on the menu:

```yaml
zs:
  builtin_tools:
    web_search: {enabled: false}
    image_search: {enabled: false}
    web_read: {enabled: false}
```

Leave them on and the node WARNs once at startup, names them, and advertises
them in `builtin_tools[]` on `/v1/zs/details` so a payer sees the offer before
sealing anything. `zs_get_time` is unaffected either way; it computes locally
and reaches nobody.

The image route is the case this is routinely confused with, and it is the
opposite one: `image_llm` is a backend **you** point somewhere, invisible to the
caller and reachable by a dedicated image model with no tool involved. That is
why 1b still refuses.

**2. `attested_passthrough` requires an upstream whose non-retention is
*confirmed*, not declared.**

This is the rung-1 posture: plaintext leaves the CVM for exactly one named
API. Four things must hold, and each is one clause of what a payer is being
told. The fifth bullet is the one that is not a requirement, and is here so it
is not mistaken for one.

- `llm.provider` must be a **passthrough** with a `base_url` to name.
  `local` runs the weights in-CVM (that is `sealed_local`, declared the other
  way round) and `vertexai` authenticates out-of-band with no retention
  signal to check.
- That `base_url` must be **`https`**, with a plain host name and no
  `user@` part. The same applies to `image_llm.openai.base_url`. Over plain
  http, whoever controls the host's network or DNS can answer as the upstream,
  retention header included. A payer's verifier applies the same parse to the
  URL your attestation names, and it refuses any other shape.
- The upstream must be admitted on **evidence the node collects itself**, and
  there are two ways to be:
  - `llm.openai.base_url` resolves to an upstream whose zero-retention the
    node **confirms per response** — today that means **xAI only**, whose
    `x-zero-data-retention: true` header is checked on every reply,
    unconditionally and with no knob. "Resolves to xAI" means the URL's
    **host** is `x.ai` or a subdomain of it, matched on a label boundary:
    `https://api.x.ai.example.com` or `https://example.com/api.x.ai` is not
    xAI, because such a server can send the header itself; or
  - the upstream **attests its own enclave** and `tee.upstream_attestation`
    tells this node to verify it (rule 2b below). The evidence there is a
    nonce-bound quote at boot and a TLS connection pinned to the key it
    attests, plus, under ACI/1, a signed per-request receipt, which is xAI's
    shape on a stronger artifact than a header.
- `llm.upstream_zdr_declared` does **not** satisfy this. It is an operator
  assertion the node cannot check, and an unverifiable assertion inside an
  attested image is still unverifiable: the measurement would certify that we
  faithfully forward to somewhere we have no evidence about.
- If the node also serves images, the image route must clear the same bar. A
  hosted backend needs confirmed ZDR; a `comfyui` runtime must be **on this
  machine** (a loopback `base_url`). A `zs_image_*` call leaves the enclave
  just as surely as a chat turn, and `comfyui_cloud` is never local.
- **The egress built-in tools are your call, not a requirement.** They default
  to **on** and are permitted here, for the reason in 1c above: the posture
  names the one upstream this node forwards to *in order to answer*, and a
  `zs_web_search` or `zs_web_read` call happens only because the caller asked
  for it in that request's `tools[]`. Turn them off with the `builtin_tools`
  stanza in 1c if you would rather not offer them at all.

Widening the legal upstream set means **building a real enforcement
mechanism** for another provider, never adding a name to a list.

**And a real mechanism is still not enough on its own — OpenRouter is the
case that shows why.** Unless `llm.allow_upstream_retention` has released it,
the node already pins `provider.zdr: true` and
`provider.data_collection: "deny"` on every OpenRouter request, and already
refuses to start when a declared model has no zero-retention endpoint at all
(an unreadable or empty coverage listing warns and proceeds).

Be precise about which axis that wins on. On **prevention timing** it beats
xAI: the pin is pre-flight, so a retaining endpoint is unroutable rather than
merely unused, while xAI's prompt has already been delivered and processed by
the time the node reads the header. On **evidence** it loses, and evidence is
the axis the retention ladder is ordered by
(`inject.RetentionUpstreamEnforced` says "Verified *indirectly*") and the axis
this whole dataflow is about. Four things a request-level pin cannot reach:

- **Nobody here can tell whether the pin was honoured.** The node asserts the
  constraint; it never observes the result. A broker that quietly ignored
  `provider.zdr` would look exactly like one that obeyed it. xAI's header is
  evidence arriving *with each response*, so an upstream that stops honouring
  the arrangement is caught on the next request. Under a posture whose premise
  is "checkable rather than promised", that asymmetry decides it on its own.
- **OpenRouter's own storage is governed by a different control from the one
  the pin sets** — the account's prompt-logging opt-in, not the ZDR /
  data-policy routing filter. The pin dominates the routing filter, which is
  why nothing has to read that half of the dashboard; it does not touch prompt
  logging, and no API exposes that setting either. Under `attested_passthrough`
  **you own that account**, so switching logging on reads every payer's prompt
  back while every attestation claim you make stays true. That is the same hole
  the forced `store: false` closes for xAI, and there is no equivalent lever
  here.
- **Its "ZDR" is not "no persistence".** OpenRouter classifies implicit KV
  caching to on-premises SSD as zero-retention-compliant, deliberately unlike
  Google's reading of the same word.
- **A broker is not the reader.** `posture.upstream_base_url` would name
  `openrouter.ai`, while the party that actually reads the prompt is whichever
  provider it routed to — chosen per request, never published. The measured
  image fixes *"send to openrouter.ai with `zdr: true`"*; it does not fix
  **who reads it**, and attestation can only certify what the image
  determines.

Note what that rules out. Pinning `provider.only` to a single sub-provider in
the measured config would answer the last point and none of the others, so it
is not the widening it looks like. Serve an OpenRouter upstream from a node
with no `tee.mode`: the pin stays in force there — again, unless released —
and the models advertise `retention: upstream_enforced`, which is the tier
that describes exactly this evidence.

**2b. A configured `tee.upstream_attestation` has to mean something.**

Declaring the block is not the claim; appraising the upstream is. Each of
these is refused at startup, because it would leave the node advertising an
appraisal it did not perform:

- **`protocol` must be `aci/1` or `tinfoil/v3`.** Those are the protocols this
  node has verifiers for. Each refuses the other's fields
  (`require_upstream_providers` and `allow_root_backdoor_env` are ACI-only,
  `require_model_repos` is Tinfoil-only), because a field the verifier ignores
  would read as a constraint to anyone checking your measured config.
- **Under `tinfoil/v3`, `require_model_repos` must be non-empty**, and each entry
  must be an `owner/name`: a config-registry project or a GitHub repository.
  The reason is the next bullet's: the router forwards to a model enclave of
  its own choosing, and this list is what holds that choice to enclaves you
  named.
- **Under `aci/1`, `require_upstream_providers` must be non-empty**, and no entry may be
  blank. This is the field that decides **who reads the prompt**, and an empty
  list is the failure that looks most like a default. An ACI/1 gateway is a
  router: it verifies each backend's enclave and serves several independent
  operators from one endpoint, so appraising the gateway establishes that the
  gateway is what it claims and says nothing about who runs the weights. With
  the list empty, every declared model would be accepted no matter which
  operator answers it.
- **Every name in `allow_root_backdoor_env` must be an actual dstack root-shell
  channel** — `DSTACK_AUTHORIZED_KEYS`, `DSTACK_ROOT_PUBLIC_KEY`,
  `DSTACK_ROOT_PASSWORD`. The key exempts only those, and a name an appraisal
  used is republished in the attestation bundle as `carve_outs` for a payer to
  read, so an unrelated name there overstates the concession to everyone
  reading the measured config.
  **And naming one does not guarantee you get it**: the exemption is honoured
  only on a guest image that has been enumerated for a way to consume an
  `authorized_keys` file and found to have none. On any other image the
  concession is withheld and the boot fails, naming the image that withheld it.
  See the appraisal below.
- **`llm.provider` must be `openai_passthrough`.** The verifier talks to a
  remote gateway. A locally-hosted runtime publishes no attestation to appraise,
  so every boot against one would fail at the first fetch — but it would fail as
  *"the gateway did not answer"*, which reads as a network problem rather than
  as a configuration that can never work.

`refresh_interval` may be `0` (meaning the default, 15m) but not negative.

**The root-shell concession is gated on the guest image.**
`allow_root_backdoor_env` names an exception you are willing to take. Whether you
get it is decided at appraisal time, from the gateway's **replayed**
`os-image-hash`, against `attest.OSImagesWithoutSSHDaemon()` — a deliberately
shorter list than the trusted-image set. Trusting an image says its measurement
maps to a published production artifact. Appearing on this second list says
somebody verified the image's rootfs against its measured dm-verity root hash,
opened it, and found no `sshd`, no `dropbear` and nothing else that reads an
`authorized_keys` file. The images do carry `getty`, `login` and `su`
binaries. Nothing starts them: there is no getty unit and no `agetty`, the
initramfs only switches root, and root's password is locked.

The distinction is the whole point. Conceding `DSTACK_ROOT_PUBLIC_KEY` concedes
*that* channel; it is only a bounded concession if that channel is the only way
in, and nothing in the env name tells you whether the image also ships an SSH
daemon somebody could reach another way. So the concession is honoured on a
scanned image and **withheld** on any other — including when the replay carried
no `os-image-hash` at all — and a withheld concession is a policy violation, so
the boot refuses. The message says which image withheld it, because otherwise it
is indistinguishable from the refusal you get for conceding nothing.

Today the scanned set is `dstack-0.6.5` alone. **`dstack-nvidia-0.5.12` and
`dstack-0.6.4` are trusted but not scanned** — their rootfs has not been
enumerated — so a gateway on either gets the strict rule and no concession is
available to it. That is the honest default, not an oversight; it changes when
the scan is run, not before.

Beyond validation, the **boot appraisal itself is fatal**: a gateway whose quote
does not verify, whose measured compose violates the policy, whose OS image is
not in the trusted set, whose replay records an unencrypted data disk (dstack
0.6 images record this; 0.5 images do not), whose replay records a key provider
other than Phala's current KMS, whose TLS key is not the one the
quote commits to, or
which serves a declared model routed to a provider outside
`require_upstream_providers` — any of those and the node exits rather than
starts with the claim unmade.

**3. Mode must be one of the supported values.**

`tee.mode` must be one of `none`, `stub`, `nvidia-cc-tdx`, `nvidia-cc-snp`,
or `dstack-tdx`. Unknown values are rejected — as is an unknown
`tee.dataflow`, which is never silently defaulted.

**4. NRAS URL is required for `nvidia-cc-*` modes.**

Stub mode and `dstack-tdx` skip this check — the latter mints its quote from
the local dstack guest agent and makes no NRAS call at all. The two nvidia
modes need a NRAS endpoint to verify their GPU EAT. The default is the public
NVIDIA endpoint; only override this if you're running a private attestation
service.

**5. Refresh interval must be positive.**

A zero or negative `tee.attestation.refresh_interval` is rejected. The
default of `1h` is the recommended starting point. Tighter intervals
(15m, 30m) are valid but increase NRAS load.

On `dstack-tdx`, keep the default too. The evidence binds the node's
**current** sealing key, so the key manager triggers a re-mint on every
rotation (20 minutes) whatever the interval is, and a shorter interval adds
mints without fresher evidence.

**6. `llm.openai.debug_dump_errors` must be false.**

Under any non-`none` mode. It writes decrypted prompt and response content to
stderr, which defeats the seal the TEE exists to provide.

## Identity (the sealing key)

Prompts are sealed to a short-lived X25519 recipient the node generates
**in memory**, inside the CVM. It is never written to disk, and the
attestation report binds to it directly: the key prompts are encrypted
to is the key the hardware attests, and it demonstrably came from inside
the enclave.

There is no long-lived age identity anywhere in the system: no
`node.key`, no `zs.identity_path`, and no encryption pubkey on chain.

### Setup

Confidential mode adds **no** registration step and no key handling.

1. **Register normally.** `createOperator(pay, usdcStake, nfdAppId)`
   issues your operator id; `createNode(pay, usdcStake, operatorId,
   signing, baseUrl)` registers this node with its hot signing address.
   Neither publishes key material.

2. **Set `zs.operator_id` and `zs.node_id`** (or `NODE_ZS_OPERATOR_ID` /
   `NODE_ZS_NODE_ID`) to the ids the contract issued. `report_data` is 64
   bytes. Bytes 0–31 are `SHA-256(ephemeral_age_pubkey || be64(operator_id))`.
   Bytes 32–63 are the model binding below, which hashes `be64(node_id)`.

   The node looks up both ids on chain at boot. If the pair is not
   registered, boot stops with `operator X not found on chain` or
   `node X/Y not found on chain`. If it is registered to a different hot
   key, boot stops with `keystore: signing address not loaded`. If it
   belongs to another registration that shares this node's hot key, the
   node boots, every payer rejects its signed ephemeral key, which names
   both ids, and the proxy reports the node as `key_binding_mismatch`.

3. **Boot the CVM.** Everything below happens on its own.

### What the node does

The sealing key rotates every **20 minutes**, stays decryptable for a
further 10-minute overlap, then is zeroed; the advertisement is valid
for 25 minutes (`internal/server/ephemeral.go`). The public half is
published as `ephemeral_age_pubkey` on `/v1/zs/details`, signed by your
hot signing key with an `issued_at`.

Attestation evidence is re-minted on every rotation, carrying
`report_data[0:32] = SHA-256(ephemeral || be64(operator_id))`. The hardware
refuses to sign a report claiming a `report_data` the in-enclave binary
did not request, so the binding cannot be forged from outside the CVM.

A restart mints a fresh key and fresh evidence with no operator action
and no on-chain call.

### The model binding

The node fills the upper 32 bytes of `report_data` with a hash over its
node id, the model catalog it advertises on `/v1/zs/details`, its posture, and
its `upstream_attestation` block:

```
H_app      = SHA-256("zs-happ-v1\0" || be32(n) || entry...)
entry      = lenStr(model_id) || lenStr(source) || lenStr(weights_digest) || u8(weights_state)
H_posture  = SHA-256("zs-posture-v2\0" || u8(0))                          no posture
           = SHA-256("zs-posture-v2\0" || u8(1) || lenStr(plaintext_terminates)
                     || lenStr(upstream_base_url) || u8(zero_retention)
                     || u8(upstream_attested) || lenStr(image_upstream_base_url))
H_upstream = SHA-256("zs-upstream-v1\0" || u8(0))                         no block
           = SHA-256("zs-upstream-v1\0" || u8(1) || every field but the two timestamps)
aux        = SHA-256("zs-aux-v3\0" || be64(node_id) || H_app || H_posture || H_upstream || nonce)
```

The entries are published as `app_models` on `/v1/zs/attestation`, the posture
as `posture` and the block as `upstream_attestation`. A verifier hashes all
three itself and refuses the node if the result differs from the signed bytes.
See zerosignal's SPEC.md §3e, "Model measurement", "Posture measurement" and
"Upstream measurement".

The posture is what the node derived from its **effective** config: after
env overrides, and after dstack's `${VAR}` substitution, which happens after
the compose is hashed. So the upstream a payer is shown is the upstream this
binary dials. The `NODE_CONFIG_YAML` text in the measured compose is not
evidence of that, because it is not what the node runs. If `image_llm` uses a
hosted API, the posture names it too, as `image_upstream_base_url`.

`weights_state` is `1` measured, `2` declared, `3` unverifiable. The four
`weights_digest_trust` tiers map onto those three: `operator_pinned` is
declared; `node_supervised`, `runtime_attested` and `operator_declared` are
measured. The finer tier is on `/v1/zs/details`, signed by the node's hot key
but not by the hardware.

**When the signed values change.** They are read at each mint. The node
re-mints on key rotation (every 20 minutes) and when the weights pass
publishes digests. It also checks the advertised catalog and the
`upstream_attestation` block every 15 seconds and re-mints when either has
changed, at most once a minute. That covers an upstream's health monitor
removing or restoring its models, a drain, discovery adding a model, and an
upstream appraisal that lapses or admits different enclaves. A re-appraisal
that only moves the block's timestamps mints nothing. `/v1/zs/details` and
`app_models` can therefore differ for up to about 75 seconds. Prices and tools
are not in `H_app`.

At boot the first mint runs before the catalog is available, so it lists no
models. It verifies; the node re-mints as soon as the catalog is ready.

A node running a release older than 9.9 leaves the upper half zero. A 9.9
payer refuses it with `aux_binding_absent`. A payer on a release older than
9.9 refuses a 9.9 node with `key_binding_mismatch`, because the older
release requires the upper half to be zero; the payer has to upgrade.

Upgrading a node to 9.9 therefore takes it out of TEE routing for every
payer still on an older release, until that payer upgrades. Requests that
do not require TEE still route to it.

Protocol 9.10 changes the aux binding again, to add the posture. 9.9 and
9.10 refuse each other's binding with `aux_binding_mismatch`, in both
directions, so the same rule applies: a node on 9.10 is out of TEE routing
for payers on 9.9 until they upgrade, and a node left on 9.9 is out of TEE
routing for payers on 9.10 until it is redeployed on a 9.10 image. Protocol
9.15 does the same again, to add the `upstream_attestation` block.

### Which payers route to you

A payer that sends `X-Zs-Require-TEE` is served by any node whose attestation
passes. One that sends `X-Zs-Require-TEE: enclave` is served only by a node
where nothing outside an attested enclave reads the prompt to answer it:

- a `sealed_local` node; or
- since 9.15, an `attested_passthrough` node on `tinfoil-gateway/v1`, with no
  hosted `image_llm` API. That node seals each prompt to a model enclave it
  appraised.

An xAI, `aci/1` or `tinfoil/v3` upstream does not qualify, and neither does any
node with a hosted image API: the level is per node, so an image route to xAI
holds back the text models beside it.

### Freshness challenges

`GET /v1/zs/attestation?nonce=<64 hex>` returns a newly minted bundle whose
aux binding hashes the caller's 32-byte nonce, echoed in `nonce`. It proves
the quote was minted after the caller chose the nonce. Without one, a bundle
is fresh to within one key rotation. Neither the reference proxy nor the
chat app sends challenges yet.

- The result is not cached. The cached bundle, which unchallenged callers
  receive, never carries a caller's nonce.
- Each request mints a TDX quote, so `zs.rate_limits.attestation_nonce`
  limits them (default rps 1, burst 5). The bucket covers the whole node,
  because callers arrive through relays and the address the node sees is
  the relay's. At most 2 challenged mints run at once. Disabling rate
  limits (`zs.rate_limits.enabled: false`) removes the bucket but not the
  concurrency cap. The unchallenged path is not limited by either.
- Every failure returns an error, never the cached bundle:
  `400 invalid_nonce` (empty, repeated, not 64 hex characters, or all zero),
  `429 attestation_rate_limited`, `501 nonce_unsupported` (stub mode),
  `503 attestation_unavailable`.

### Checking it

```bash
NODE_URL=https://your-node.example.com
curl -s "$NODE_URL/v1/zs/details"     | jq -r .ephemeral_age_pubkey
curl -s "$NODE_URL/v1/zs/attestation" | jq -r .node_pubkey
# → the same age1... recipient from both
```

Fetch both in quick succession. A disagreement is usually a rotation
caught mid-flight — re-run before treating it as a fault.

### What needs an encrypted volume

Not the sealing key, which never touches disk. Two other paths do, and
the [deployment pitfalls](#common-deployment-pitfalls) below cover them:

- `tee.attestation.evidence_cache_path` — the last minted bundle.
- `zs.settlement_db_path` — the settlement ledger.

Neither is prompt material, but both are operational state a host can
read on a bind-mounted volume.

## End-to-end validation with stub mode

Before you pay for H100 / CVM time, exercise the entire confidential-mode
pipeline on your laptop using `tee.mode: stub`. Stub mode produces a
deterministic, well-formed-but-untrusted attestation bundle that lets
every component on both sides — node config gate, `/v1/zs/details`
advertisement, `/v1/zs/attestation` handler, proxy verifier, routing
filter, dashboard badge — execute the same code paths it will execute in
production. The only thing missing is the actual hardware-rooted
evidence chain.

A stub node **never receives `X-Zs-Require-TEE` traffic** (or traffic for
any model in the proxy's `zs.tee.require_for_models` list), with or
without the proxy's `zs.tee.allow_stub`. Routing TEE-required traffic
needs an *attested* node: one that verified **and** whose guest image
and compose matched a published release. A stub bundle carries neither
measurement, so the most it can reach is verified:

- Without `allow_stub`, the verifier refuses it (`verified: false`,
  `stub_not_allowed`).
- With `allow_stub: true` (dev only), it verifies (`verified: true`,
  `attested: false`).

Plain requests (no `X-Zs-Require-TEE` header) still route to a stub
node either way: the TEE filter applies only to a request that requires
it. To see real TEE-required routing, use a dstack node running a
published release; see [Deployment recipes](#deployment-recipes).

### Walkthrough

**1. Configure your local node.**

In your `config.yaml` (the one a normal non-TEE deployment already uses),
add the `tee:` block:

```yaml
tee:
  mode: stub
  attestation:
    refresh_interval: 1m
    evidence_cache_path: /tmp/zs-tee-stub.json
```

The shorter `refresh_interval` lets you watch the refresh loop tick
without waiting an hour. `evidence_cache_path` under `/tmp` is fine for
laptop dev — production must put it on a CVM-encrypted volume per
[Common deployment pitfalls](#common-deployment-pitfalls), but stub
mode is not production.

The validator will reject the config unless `llm.provider: local` is
also set — see [Hard rules](#hard-rules-and-validation). For a fully
local stub run, point `llm.local.binary_path` at your `llama-server`
binary and configure one model under `llm.local.models`. The standard
[operator guide](./operator-guide.md#option-1--local-llamacpp-recommended-for-self-hosted-gpus)
covers this in detail.

Start the node:

```bash
NODE_CONFIG=./config.yaml zs-node
```

You should see `tee attestation enabled mode=stub …` in the startup
logs.

**2. Configure your local proxy.**

In the proxy's `config.yaml`:

```yaml
zs:
  tee:
    verifier: nras
    allow_stub: true   # dev only — production leaves this false
```

Start the proxy:

```bash
PROXY_CONFIG=./config.yaml zs-proxy
```

You should see `zs.tee.allow_stub is true — accepting stub-mode TEE
evidence; DO NOT use in production` at startup.

**3. Verify the surface.**

Hit the node directly to confirm what it advertises:

```bash
NODE_URL=http://localhost:9090
curl -s "$NODE_URL/v1/zs/details" | jq .tee
# {
#   "mode": "stub",
#   "attested_at": "2026-04-29T...",
#   "evidence_url": "/v1/zs/attestation"
# }

curl -s "$NODE_URL/v1/zs/attestation" | jq .
# {
#   "mode": "stub",
#   "node_pubkey": "age1...",
#   "operator_id": 42,
#   "report_data": "<base64>",
#   "generated_at": "2026-04-29T...",
#   "refresh_seconds": 60,
#   "stub": true
# }
```

Both should return 200. If `/v1/zs/attestation` returns 404
`attestation_disabled`, the node didn't pick up `tee.mode: stub` — check
the startup logs for the validator error.

**4. Confirm the proxy verified your operator.**

After a registry refresh (default 5m, see `PROXY_ZS_REFRESH_INTERVAL`),
read the proxy's view of your node:

```bash
PROXY_URL=http://localhost:9376
OPERATOR_ID=42   # yours
curl -s "$PROXY_URL/v1/zs/operators" \
  | jq --argjson id "$OPERATOR_ID" '.operators[] | select(.operator_id == $id) | .tee'
# { "mode": "stub", "verified": true, "attested": false, "attested_model_ids": null }
```

`verified: true` with `attested: false` is the expected stub result, and
so is the proxy's WARN `operator attestation passed but is not attested
for routing`. A `key_binding_mismatch` warning has three causes; see
[Troubleshooting](#proxy-reports-key_binding_mismatch).

**5. Drive a TEE-required request.**

```bash
curl -s -X POST "$PROXY_URL/v1/chat/completions" \
  -H 'Content-Type: application/json' \
  -H 'X-Zs-Require-TEE: nvidia-cc' \
  -d '{"model":"<your-local-model>","messages":[{"role":"user","content":"hello"}],"max_completion_tokens":32}'
```

Expect `503 service_unavailable` with code `no_tee_capacity`: the proxy
never sends a TEE-required request to a node that is not attested. (If
an attested node elsewhere on the network serves the same model id, the
request goes there instead, so use a model id only your node serves.)
The same request without the header returns a normal chat completion
from your node.

**6. Confirm the dashboard badge.**

Open the operator UI (`ui/`, `pnpm run dev`). Your operator should now
show a green `TEE` badge next to its id; clicking through to the
detail dialog should show a "Hardware attestation" section with mode
`stub`, the `attested_at` timestamp matching your last successful
refresh, and the evidence URL.

If the badge is missing, the dashboard probably can't reach your node's
`/v1/zs/details` directly (CORS, localhost binding, or a port
firewall). The badge component is best-effort — it does not surface
fetch errors. Check the browser console.

### What stub mode does NOT validate

- Real hardware attestation chains (TDX/SEV-SNP signature verification,
  NVIDIA EAT / NRAS round-trip).
- The CVM-level memory-encryption guarantee — stub mode runs in your
  laptop's normal user-space memory, where the operator (you) can
  trivially read prompt content.
- The CVM-encrypted volume requirement for `evidence_cache_path` and
  `settlement_db_path` — stub mode leaves both in plaintext on your
  filesystem.

Once stub validation passes end-to-end, the [deployment recipes](#deployment-recipes)
below pick up where you left off, swapping `tee.mode: stub` for the
real platform string and removing `allow_stub: true` from the proxy.

## Deployment recipes

These are the two paths with the lowest friction for v1. They cover
~95% of confidential-GPU deployments today; bare-metal and other-cloud
recipes are sketched in [Bare-metal SEV-SNP and GCP H100](#bare-metal-sev-snp-and-gcp-h100)
below.

### Common deployment pitfalls

These apply to every CVM + GPU CC deployment regardless of platform —
read before you provision so you don't burn H100 hours on misconfig.

**Pin every container image by digest, never by tag.** The compose
hash (Phala/dstack) or VM image hash (Azure/GCP) is what the CPU
report's measurement field captures. A floating tag like
`server-cuda-latest` produces a different measurement on every pull,
which means proxy verifiers see a moving target and refuse to seal.
Use `image: ghcr.io/...@sha256:...` form for both `zs-node` and
your inference engine image.

**GPU CC is bound at host configuration, not per-VM.** You cannot
toggle CC on/off after the host boots. If `nvidia-smi conf-compute -f`
shows `Off` from inside your CVM, the GPU was provisioned without CC
and you need a fresh host. On Phala this is a node choice — an H200 node
(`h200.small`; there is no `.cc` suffix, and it is dashboard-provisioned
rather than CLI-provisionable, with roughly a day of lead time). On Azure NCC
H100 v5, CC is the default for the SKU; on bare metal it requires
host-level driver flags + GPU firmware that supports CC.

**Outbound network access from the CVM to NRAS.** The proxy verifier
posts the GPU EAT JWT to `https://nras.attestation.nvidia.com` to get
a verdict. If your CVM blocks outbound 443, the verdict will fail with
`nras_unreachable`. For air-gapped deployments use the `nvtrust` SDK's
local-verifier mode (not yet wired in v1's `NRASVerifier` — see
zerosignal's TEE.md §9.2 for the swappable interface).

**NVIDIA driver and `nvtrust` SDK versions are coupled.** A driver
older than ~535 lacks the CC support zerosignal's SPEC.md §3e relies on; an
`nvtrust` version that pre-dates your driver may emit EATs the current
NRAS endpoint rejects. Pin both inside the CVM image — the version
combination is part of the attested measurement.

**Host-mounted volumes are visible to the host.** If you bind-mount
`./data` from the host into the CVM, the host operator can read every
byte you write to it. `evidence_cache_path` and `settlement_db_path`
MUST land on a CVM-encrypted volume. On Phala/dstack this is the default
volume class; on Azure use a confidential-disk-encrypted Premium SSD,
not a regular Premium SSD; on bare metal use dm-crypt with the key
sealed to the CVM.

**Same-CVM colocation of node + inference engine.** The node and its
inference subprocess (`llama-server` or vLLM) MUST run inside the same
CVM. Running them in separate containers on separate VMs — even if both
are confidential — would put the prompt on the network between them,
and the network is operator-visible. Compose them into one project so
the same compose hash attests both, and use loopback / unix sockets
for the inter-process channel.

**vLLM users: `--enforce-eager` is required for now.** vLLM's CUDA-graph
compilation does not currently work cleanly with GPU CC mode (~3–5%
throughput hit; see zerosignal's TEE.md §3.4 for context). If you're running
vLLM as your inference engine, pass `--enforce-eager` until upstream
fixes the interaction. This is a temporary cost — track the upstream
issue if your throughput requirements are tight.

**Operator id binding is permanent.** The `report_data` hash burns the
on-chain operator id into every attestation report. If you re-register
under a new operator id (rotation, lost owner key, separate test/prod
accounts), you must re-mint evidence — one operator id per CVM
deployment. The node does this for you on restart (evidence is re-minted
every rotation regardless). A wrong id either stops boot or, if it
belongs to another registration that shares this hot key, is refused by
every payer at the signed ephemeral key, and the proxy reports it as
`key_binding_mismatch`; see [Setup](#setup).

### Phala Cloud / dstack

**This is the deployment path with a working end-to-end verifier today.**
`tee.mode: dstack-tdx`, CPU-only Intel TDX. The step-by-step recipe —
Dockerfile, compose, config, deploy ordering — lives beside the files it
describes, in [`../deploy/dstack/README.md`](../deploy/dstack/README.md). What
follows is what an operator needs to *decide* before running it.

[Phala Cloud](https://phala.com/cloud) runs CVMs on TDX hosts and ships the
`dstack` runtime. Its model is "the compose hash becomes the attested
measurement": dstack wraps your compose into `app-compose.json`, extends the
hash of that into RTMR3, and publishes a runtime event log alongside the
quote. A verifier **replays** that log against the hardware-signed RTMR3 to
recover which image ran — nothing is taken on the node's word.

#### Pick a rung first

|  | **Rung 1 — `attested_passthrough`** | **Rung 2 — `sealed_local`** |
|---|---|---|
| Where plaintext ends up | one named zero-retention upstream | inside the CVM |
| `llm.provider` | `openai_passthrough` (xAI today) | `local`, or `kronk`/`lmstudio`/`llamacpp` on loopback |
| Instance | `tdx.small`, ~$0.058/hr | CPU `tdx.large`/`xlarge` ~$0.232–0.464/hr, or `h200.small` ~$4.80/hr. Payers accept only measured sizes: see [Troubleshooting](#payers-refuse-a-node-that-boots-and-attests-on-an-instance-size-or-gpu) |
| Image | `zs-node` + a config file | `zs-node` + a digest-pinned engine as a second compose service |
| Throughput | the upstream's | single-digit tok/s on CPU; GPU-bound on `h200.small` |
| Retention tier advertised | `upstream_confirmed`, or `upstream_attested` with `tee.upstream_attestation` | `tee_attested` |
| Verifier | shipping | shipping, but see the compose caveat below |

Rung 1 is the cheaper and faster deployment and makes a genuinely weaker
promise. Say the promise out loud, because it is the thing a payer is
choosing between:

> Your prompt is readable by exactly one party — the named upstream — under
> their zero-retention terms. The node operator is not that party and cannot
> become it.

**Rung 2's weights do not have to be baked into the image** — that guidance is
withdrawn, and the reason it was given is worth keeping. The concern was real:
a downloaded weight file sits outside the measurement, so an operator could
swap it behind a passing attestation. What closes that is *provenance* rather
than baking. The engine runs inside the measurement, so the content digest it
reports for the artifact it loaded is evidence rather than a claim, and the
node cross-checks that digest against the one the source repository publishes
(`weights_digest_trust: runtime_attested` plus
`weights_registry_match: matched`). Baking a multi-GB artifact into every
release was the price of not having that chain.

**But the engine's digest is part of this shape's release skeleton.**
`attest.ExtractComposeSkeleton` lifts the **first** `image:` and no other: the
node image still varies per release, while the engine below it is preserved
verbatim and must therefore be pinned by digest
(`ErrComposeUnpinnedSidecar`) — a preserved mutable tag would preserve nothing.
So this shape's release skeleton is a **different value** from the
single-service one, and bumping the engine is a release-level event rather than
an operator-local edit. Both are published: a release appends **two** skeleton
entries to the payers' trust list, so a payer needs no special
configuration to route to either. Emit this shape with
`zs-node tee compose --gpu`; verify with the same command minus the flag, which
reads the shape off the file.

A shape that is *not* a published release — a spike, or one mid-development —
reaches a proxy's TEE-required traffic only when that proxy adds it to its own
two release lists, keeping the release match on, and refreshes them after each
proxy upgrade ([`deploy/dstack/README.md`](../deploy/dstack/README.md#unpublished-shapes)
has the steps). A browser-client payer cannot add one. Per-deployment pinning instead
(`enforce_compose_skeleton: false` plus `trusted_compose_hashes`) lets the
evidence verify, but the node is not attested and receives no TEE-required
traffic.

On CPU, slow decode still collides with the platform's ~180s kill window: a
long response can be truncated by a restart. On `h200.small` it does not, but
note that a large model's first load off the encrypted volume takes minutes —
the boot usage probe allows 20 minutes for a weight-loading backend.

**The GPU shape is early, and it has one disclosed gap.** There is no GPU
attestation in it at all — `POST /v1/AttestGpu` is unavailable on the dstack
NVIDIA 0.5.x line — so this is a `dstack-tdx` CPU-TEE deployment that happens to
have a GPU attached, and nothing here is a statement about GPU memory. What it
does prove is which weights are loaded, to the byte.

It used to have a second, and that one is closed. Kronk downloads its native
llama.cpp library at startup, from `github.com/hybridgroup/llama-cpp-builder`,
onto the `kronk-data` volume — which is outside the measurement. Through v1.32.3
it verified that download with nothing, so the measurement covered the node
binary, the engine's image and the weights digest, but not the code that
executes those weights. Since **v1.32.5** the engine bakes the expected digest
into its own binary, as `<tag>@sha256:<manifest-digest>`, and refuses to start
if what is on the volume does not match — so the digest is inside the
measurement even though the bytes are not. On a fresh volume the library already
in the image satisfies that pin and nothing is downloaded at all.

Two consequences for a deploy. `KRONK_LIB_VERSION` must stay **unset**: the
baked pin is what verification runs against, and a bare tag set by hand drops
back to digests served by the same host as the assets — a damaged-download
check rather than a substituted-download one — or, for a tag older than the
manifests such as `b10639`, to no digests at all, which aborts startup.

And an **existing `kronk-data` volume is fine to upgrade in place.** A library
older than the engine's baked version is replaced and verified. The one shape
that fails is a library *newer* than it, which an engine running unpinned could
have left: the version check keeps what is on disk, short-circuits the install,
and then finds a copy with no install record. There is no shell into the CVM to
delete just the library, so recovering from that means a new volume and a
re-pull of the weights — worth knowing before assuming every upgrade needs one.

#### Five things that are measured differently here than you'd expect

1. **Config rides the compose as literal text, and the claim rests on the
   binary, not the text.** dstack hashes the compose file *verbatim, before
   `${VAR}` substitution* — so a `NODE_CONFIG_YAML` block scalar written out in
   full is inside the measurement, while a `${SECRET}` reference is not. But
   the payer's verifier does not read that text: the skeleton check lifts the
   `NODE_CONFIG_YAML` body out, and an env override or `${VAR}` could change
   what the node runs anyway. Under rung 1 the claim "configured to forward to
   *this* `base_url` and no other" is carried by the posture, which the
   measured binary derives from its effective config, validates at boot, and
   signs into `report_data`. Writing the config out in full still matters for
   an auditor reading your compose, but not for that proof.

   An earlier version of this recipe baked `config.yaml` into a derived image
   instead. It had the requirement right and the mechanism wrong, conflating
   dstack's encrypted env channel (genuinely unmeasured) with literal env text
   in the compose (measured) — and the cost was that every operator had a
   distinct image digest, so a verifier's allowlist could not scale. The
   Confidential Space contrast still holds for **secrets**: there
   `container.env` is published and therefore attested, so do not port that
   recipe here.
2. **Secrets stay in env as `${VAR}` references, and that is correct.**
   Unmeasured is right for a key. The compose measures variable *names* — they
   become `allowed_envs` in the measured document — so a reader learns which
   secrets exist and no more, and a verifier can refuse a node whose
   `allowed_envs` names anything that is not a secret. That last part is what
   stops the env channel becoming a general unmeasured override path for any
   `NODE_*` setting. Verified on a live CVM: adding a name moves
   `compose_hash`, changing a value does not.

   **Since proto 9.6 this is a disclosure rule, not only a measurement one, and
   the difference matters if you are ever tempted to inline a secret.** The node
   now serves the whole `app-compose.json` — including your `NODE_CONFIG_YAML`
   verbatim — at `/v1/zs/attestation`, unauthenticated, to anyone who asks. That
   is deliberate: it is the preimage a payer hashes to check the measurement, and
   your configuration being *readable* is a feature of rung 1. But it changes what
   a mistake costs. Moving a key up into the literal block to unblock a deploy
   whose `${VAR}` substitution is not resolving used to cost you a moved
   `compose_hash`; it now publishes that key to every payer on the network. There
   is no warning for this — treat the measured block as world-readable, because it
   is.
3. **`phala deploy` defaults to a DEV OS image.** Auto-selection picked
   `dstack-dev-0.5.9` on 2026-08-25, and every attestation claim verifies
   *identically* on it while its hardening guarantees do not hold. Pass
   `--image dstack-0.6.5` explicitly. The proxy and the browser client both
   ship `trusted_os_images` preset with the production images, so the mistake
   is caught without anyone configuring anything — but a proxy user who set
   that list to `[]` has turned the catch off.
4. **`phala deploy` also installs YOUR ssh key unless you pass `--no-dev-os`.**
   The same dev-image default has a second effect nothing prints: the CLI
   searches `~/.ssh/{id_rsa,id_ed25519,id_ecdsa,id_dsa}.pub`, takes the first
   that exists, and appends it to the deployment as `DSTACK_AUTHORIZED_KEYS`,
   which Phala's pre-launch script writes to root's `authorized_keys` inside the
   CVM. An operator holding a root shell in the guest is not making the claim
   the attestation implies, so this is not a hardening preference — it is the
   claim. The only visible trace is that name appearing in the measured
   `allowed_envs`, which is how it was found (in a capture from our own probe).
   `--ssh-pubkey` is the deliberate form of the same thing, via
   `/dstack/user_config`; it belongs on a debugging CVM, never a serving one.
5. **The compose file is a published artifact, and its comments count too.**
   Item 1 makes literal text measured; the consequence is that
   `docker-compose.yaml.example` is normative text rather than a template —
   obtain it with `zs-node tee compose`, which writes it byte-for-byte and,
   re-run over an existing file, verifies it instead of overwriting. The node
   also checks its own measured compose at boot and WARNs when it is not the
   published release, because that failure is otherwise invisible from your
   side. A
   verifier lifts out exactly two spans — the `image:` reference and the
   `NODE_CONFIG_YAML:` block body — and hashes *everything else as text*:
   comments, key order, indentation, quoting.

   Two details of how those spans are cut, both biting toward a surprise
   refusal rather than a surprise pass: the image line must be a bare
   `image: <ref>` (a quoted reference or a trailing `# comment` is not
   recognized as the image span, so it stays in the hashed text *and* the file
   reads as declaring no image), and a tab in a line's leading whitespace is
   refused outright rather than merely mismatching — YAML forbids tab
   indentation, and its presence makes "indented deeper than the key"
   ambiguous, which is the rule deciding where your config block ends.

   **That comparison is live.** Both verifiers carry the published release
   skeletons and match your document against them, so a reformatted file is
   refused — and refused silently, from your side: the deploy succeeds, the node
   boots, the quote verifies, and payers who require attested hardware route
   elsewhere. Treat the file as
   fixed, and when you need to know what a verifier makes of it, run
   `zs-proxy tee inspect` (below) rather than guessing.

   **"Fixed" means the text outside those two spans. Your config block is not
   part of it, and the whole block is yours** — the lift takes the entire
   `NODE_CONFIG_YAML` body, not merely the lines the example marks `EDIT ME`.
   Change `max_active_tickets`, `ticket_ttl`, `refresh_interval`, your models
   and rates, or any setting the example never mentions, redeploy with
   `phala deploy --cvm-id`, and no verifier has to be told: `compose_hash`
   moves, the skeleton digest does not. The `EDIT ME` markers are the two
   placeholders that *fail at startup* if you leave them — a floor, not a
   ceiling. What genuinely is fixed inside the block is smaller, and the file
   labels each line: `tee.dataflow`, `llm.openai.base_url`, `debug_dump_errors`
   and any image route are the rung-1 claim and the node refuses to start if you
   weaken one; the `builtin_tools` block is yours to set either way (1c above);
   the drain timings, the `0.0.0.0`
   listen, `tls.mode: "off"`, `ip_sync` off and the `/data` paths are
   load-bearing with **nothing** checking them, so an edit there leaves a node
   that looks healthy while truncating paid responses or overwriting its own
   registered `baseUrl`.

   One exception inside `environment:` that is easy to miss: the two `${VAR}`
   secret lines sit at the same indentation as `NODE_CONFIG_YAML:`, so the
   block ends before them and they are part of the hashed skeleton. Adding a
   third env name de-routes you — which is exactly the check that stops the
   unmeasured env channel becoming a general override path for any `NODE_*`
   setting.

   The rigidity buys the property that makes content validation worth having:
   nothing enumerates what is forbidden, because a host bind mount, a
   `privileged: true`, a second service and an `entrypoint` override are all
   simply text the published file does not contain. The alternative — a rule per
   hazard — needs a YAML parser in Go *and* in the browser, and two parsers
   disagreeing about anchors or duplicate keys is not a crash: it is a proxy and
   a client reaching opposite verdicts on identical evidence.

#### The stated costs of rung 1

- **`previous_response_id` continuation does not work.** Under
  `dataflow: attested_passthrough` the node forces `store: false` even when a
  caller explicitly sends `store: true`. This is deliberate: the operator owns
  the upstream account, so upstream retention is otherwise exactly the channel
  through which they read prompts back while every attestation claim they make
  stays literally true.
- **The advertised retention tier is `upstream_confirmed` (or
  `upstream_attested` with `tee.upstream_attestation`), not `tee_attested`.**
  The prompt does leave the node, and `tee_attested` claims it does not. What the attestation adds on top — that the forwarding behaviour
  is fixed by the measured image — rides the `posture` block on
  `/v1/zs/attestation` rather than inflating a tier whose meaning is fixed.
- **~180s to drain, platform-imposed.** `stop_grace_period` does not own that
  window (measured: a compose asking 400s was still killed at ~180). The node's
  350s defaults would be killed mid-drain; set `drain_grace` / `drain_timeout`
  / `shutdown_timeout` to sum below it.
- **You must run a published `zs-node` release, edited only in the two spans —
  this is the real cost of rung 1.** A payer's verifier matches your compose's
  skeleton against a list of published release digests and its `image:` against
  a list of published image references, so a locally patched image, a file you
  reformatted, or an image you built yourself is not routable. The artifact
  those lists are computed from is `deploy/dstack/docker-compose.yaml.example`,
  which is **embedded in the binary** — run `zs-node tee compose` to write it,
  rather than fetching it from a repository you may not have access to. The
  committed copy carries an all-zeros image digest on purpose (the file is
  inside the binary that is inside the image whose digest it would name, so a
  real value there would be a sha256 fixpoint); the emit command resolves the
  real digest from the registry.

  **A payer recognizes a release in one of two ways, and you do nothing for
  either.** The SDK that `zs-proxy` and the browser client run lists the
  releases that existed when it was built. For a newer one, your node serves the
  release's **signed record** with its evidence. GitHub Actions signs one for
  each release once a maintainer approves it, and it names the image digest and
  the compose skeletons that release ships. The payer checks the signature
  itself, against keys its SDK pins, so your node can't make or alter a record
  and the payer needs no update to recognize a new release.

  The node fetches its record from GitHub and runs the payer's checks on it
  first, so allow outbound HTTPS to `api.github.com` and to
  `tmaproduction.blob.core.windows.net`, where GitHub stores it. Without a record the node
  still publishes evidence, but only payers whose SDK lists your release count
  it as attested, and the node
  [logs a WARN](#warn-publishing-evidence-without-this-releases-signed-record).

  The guest OS image has a list of its own, `trusted_os_images`, and no record.
  It moves when Phala ships a guest image, not when we cut a release. If you
  maintain these values rather than merely deploy against them, the runbook for
  all three is
  [`deploy/dstack/README.md`](../deploy/dstack/README.md#maintaining-the-trust-values-maintainers-not-operators).

  This **replaces** the old per-deployment hand-paste, where every payer had to
  add your `compose_hash` to their own `zs.tee.trusted_compose_hashes` and every
  config edit invalidated all of those entries at once. That key still exists as
  an optional extra pin for a payer who wants to bless one specific deployment,
  but it is no longer required and a browser client — which has no such list and
  could never use it — now verifies you like any other payer.

  **You must publish the `app_compose` preimage.** Since proto 9.6 this node
  publishes it and refuses to mint evidence whose document disagrees with its
  own replay, so `compose_hash` is re-derivable by anyone: `sha256(app_compose)`
  *is* that value. Both verifiers run the shared content rules from
  `proto/*/attest` against that document, hashed against their own replay first.
  A bundle carrying no preimage is now **refused** rather than skipped. The skip
  was tolerable only while a hand-blessed `compose_hash` stood behind it, and it
  left an operator whose hash was already blessed able to evade every content
  rule by simply not publishing — easier than substituting a document. With the
  release match as the gate there is nothing standing behind the skip.

  **Check what a verifier makes of your node before anyone routes to you:**

  ```bash
  zs-proxy tee inspect https://<app-id>-9090.<gateway-domain> --chain
  ```

  It replays your event log, gates your published document against the
  measurement, and prints both release-allowlist values along with every rule
  your compose violates. **Pass `--chain`.** Without it the quote's signature is
  never examined and the replay is arithmetic over bytes your node supplied, so
  the report says `verified: false` and prints `quote chain: NOT CHECKED`.

  The release match rests on three proxy keys set together —
  `zs.tee.enforce_compose_skeleton: true` plus `trusted_compose_skeletons` and
  `trusted_node_images` — and `zs-proxy` ships all three populated, so a payer
  gets this without configuring anything. Enforcement is its own key rather than
  being inferred from the lists being non-empty, so an empty list refuses every
  node instead of checking nothing.

  **A payer on an SDK older than proto 9.17 reads no release records.** It
  recognizes your release only once it updates. A proxy operator can also add
  your release to their own two lists.

#### If you configured `tee.upstream_attestation`, your bundle carries a second appraisal

`/v1/zs/attestation` then also serves an `upstream_attestation` object. It is a
**pointer plus the honest caveats**, deliberately not our verdict and
deliberately not the evidence itself — the upstream's full report is ~51 KB and
its session-evidence blob ~267 KB, so carrying either would bloat every fetch of
your bundle. Your node's quote signs the whole object except its two timestamps
(`H_upstream`, "The model binding" above), so nothing between you and the payer
can edit it:

| Field | What it is for |
|---|---|
| `protocol` | `aci/1`, `tinfoil/v3` or `tinfoil-gateway/v1` |
| `base_url` | the gateway or router this node forwards to |
| `report_url` | where a payer re-fetches the report **with their own nonce** — stronger than us carrying ours, since a nonce we chose proves nothing to them. For Tinfoil it is `https://<host>/.well-known/tinfoil-attestation`, which needs no API key; under `tinfoil-gateway/v1` the payer adds `enclave=<host>` to fetch one model enclave's document |
| `keyset_digest` | what the upstream's `report_data` commits to; it is what ties the report a payer fetches to the keys this node leased. Under `tinfoil/v3` it is the sha256 of the document's `crypto_material`; under `tinfoil-gateway/v1` it is a digest over `enclaves` |
| `enclaves` | `tinfoil-gateway/v1` only: every model enclave the node admitted, as `{model, host, keyset_digest}` |
| `verified_at` / `lease_expires_at` | when the appraisal was taken, and the keyset's own `not_after` that bounds it |
| `carve_outs` | **the honesty field** — every exception this node accepted, e.g. `root_backdoor_env:DSTACK_AUTHORIZED_KEYS` |

Read `carve_outs` first. The node cannot advertise a clean appraisal it did not
get, so anything listed there is a rule the upstream violates and you chose to
accept; the entry is derived from `allow_root_backdoor_env` in your own measured
config, so it is checkable against `app_compose` rather than taken on trust.

An absent `root_backdoor_env` entry is therefore stronger than "the operator did
not ask for one": a concession is published only when it was actually honoured,
and it is honoured only on a guest image enumerated to contain no SSH daemon. A
node that named the env on an unscanned image does not publish a quieter bundle —
it does not boot.

Two limits are structural and no amount of evidence closes them. dstack measures
environment **names, not values**, so a permitted root-shell env tells a verifier
that the channel exists and nothing about what was put in it. And RTMR3 records
**boot**, not runtime — a clean replay describes what started, not what is
running now. That is why this buys a tier below `sealed_local` rather than beside
it.

One more thing a payer **cannot** re-check: the per-request half. ACI/1 binds a
receipt to the credential that made the request (§7.6), so only this node can
fetch the receipt for your traffic. The node verifies it — signature, keyset,
model, and the hash of the bytes it returned — and the guarantee sentence for a
**stream** is *"pinned before, verified after"*: the pre-flight pin makes the
gateway refuse an unverified route before it ever sees the prompt, and the
receipt check happens once the response is complete, so on a stream it cannot
refuse a response already on the wire. It de-routes the upstream instead.

#### A Tinfoil router as the upstream

`protocol: tinfoil/v3` points the node at a Tinfoil router, for example
`llm.openai.base_url: https://inference.tinfoil.sh/v1` with your own Tinfoil API
key in `NODE_LLM_OPENAI_API_KEY`, and `require_model_repos` naming the model
enclaves you serve. The node runs as a cheap CPU CVM (`tdx.small`), and
the GPU work, billed per token, happens in Tinfoil's enclaves. The models
advertise the `upstream_attested` retention tier, which a payer shows only
after verifying this node itself. On ACI/1, naming any
`allow_root_backdoor_env` channel forfeits that tier.

What the node checks at boot and at every `refresh_interval`:

- **The router's own document**, fetched with a fresh nonce and no API key.
  It must be V3, which is the version that commits to the nonce.
- **The hardware.** On SEV-SNP, the report must be signed by AMD. The guest
  must not permit debug or a migration agent. Its firmware, and the firmware
  it was launched on, must be at or above the floor this release pins for its
  CPU stepping, and committed firmware must equal current firmware. It must
  report its memory alias check complete (AMD-SB-3015, BadRAM). AMD's
  revocation list covers only its intermediate keys: old firmware is not
  revoked, which is why the floor exists. On TDX, the quote
  must chain to Intel through Intel's PCS at an up-to-date TCB, and must not be
  a debug guest. The floor is pinned per CPU model and stepping, and today
  only for Genoa; a router on any other AMD CPU, Turin and Genoa-X included,
  is refused until a zs-node release pins one.
- **The release.** The measurement must equal the one a Sigstore-signed
  release of `tinfoilsh/confidential-model-router` predicts. The signature
  must come from a workflow run of that repository at that tag, and must be
  logged in Rekor. Once the node has admitted a release, an older one is
  refused until the node restarts, so a router moved back to an earlier
  release stops your node serving. The release seen at boot is not held to
  any minimum.
- **The TLS key.** The key the document attests must be the key the live
  connection presents. Every request then goes over a connection pinned to it.
- **The model map.** The router's published map
  (`/.well-known/tinfoil-proxy`), read through the pinned connection, must
  send every model you declare to an enclave in `require_model_repos`. Each
  model entry names a config-registry `project` (`tinfoil-inference/<name>`),
  which is what the router verifies that model's enclaves against; the
  enclaves outside the registry (doc-upload, pii-filter, websearch) name a
  GitHub `repo` instead. The node pins the project, or the repo for an entry
  with no project. A config listing a model's older `tinfoilsh/confidential-*`
  repository is refused, and the refusal names the project to list for each
  such model. Pinning projects needs zs-node 0.39.0 or later. The map is read
  only at these checks, so a map changed in between goes unseen for up to one
  `refresh_interval`.
- **Cache salting.** The router's measured config must set
  `CACHE_SALT_ENABLED: "true"`. Without it the router ignores
  `user_cache_secret`, and every caller shares one prompt cache.

`zs-node doctor` runs this same appraisal from your config, in its Upstream
attestation section, and fails wherever the node would refuse to start. Run it
before you deploy. `zs-node init --from` keeps your `tee:` block as you wrote
it, unless you pass `--tee`, which writes the block again.

**The quick path.** Four commands take a Tinfoil key to a deployable compose:

```bash
export NODE_LLM_OPENAI_API_KEY=<your Tinfoil key>
zs-node init --tee dstack-tdx --base-url https://inference.tinfoil.sh/v1 \
  --models gpt-oss-120b --operator-id <id> --node-id <next id> --no-chain --config config.yaml
zs-node doctor --config config.yaml --no-chain
zs-node tee compose --config config.yaml
```

Before `tee compose`, check each model's `input_rate` and `output_rate`.
`init` takes them from the models.dev catalog where it lists the model, or asks
for them; set them from Tinfoil's per-token price plus your margin. They are
net of the protocol fee, and they are in the measured config, so a later change
is a `tee compose` re-run and an in-place `phala deploy --cvm-id`.

Then deploy with the command `tee compose` prints. The copy in the compose's
header leaves the OS image out: it is inside the skeleton, so an image named
there would go stale as soon as payers stopped trusting it.

```bash
phala deploy --name <name> --compose docker-compose.yaml --image dstack-0.6.5 \
  --no-dev-os --listed --instance-type tdx.small -e .env.secrets
```

Put the Tinfoil key (`NODE_LLM_OPENAI_API_KEY`) and the node's signing
mnemonic (`OPERATOR_SIGNING_MNEMONIC`) in the `-e` file: the `export` above
reaches only `init` and `doctor` on your machine. Leave out `--kms`: payers
accept only the KMS of Phala's that this release lists, and any other KMS, an
on-chain one included, has its own root. After
registering, `zs-proxy tee inspect <url> --chain` must print
`key-provider: [a trusted KMS]`.

The node is registered after the first deploy, because its base URL contains
the Phala app id (`../deploy/dstack/README.md`, "Registration ordering"). So
`--node-id` is the "next id" the operator page at operator.zerosignal.ai
shows: node ids are assigned in order and never reused. Once the node is
registered, drop `--no-chain` to check it on chain too; doctor then needs the
signing mnemonic in your environment.

`init --tee dstack-tdx` writes the `tee:` block and fits the config to the
compose:
- It reads the router's model map and lists the config-registry project of
  each model you serve in `require_model_repos`, or its repository where the
  map names no project.
- It reads each model's `source:` from its enclave config on GitHub: for a
  project, `model-configs/<name>.json` in `tinfoilsh/inference`; otherwise
  `tinfoil-config.yml` in the model's repository at the release the map names.
  That config is what Tinfoil measures into the enclave, but init reads it
  unverified, so the source is a proposal you attest by serving it, as with
  any other source. Tinfoil's ids, such as `gpt-oss-120b`, name no Hugging
  Face repository, so without a source the provenance gate drops them. The
  revision the config pins is left out, because it changes with each Tinfoil
  release.
- A model the map lacks is refused if you named it in `--models`, and left
  out otherwise, since the node refuses to start on a model it cannot pin to
  an enclave.
- It sets `server.listen: 0.0.0.0:9090`, puts the ledger and evidence cache on
  `/data`, and sets drain timings that finish inside the compose's 170 s stop
  grace.
- It writes the whole `tee:` block again, so edits you made to a `--from`
  file's block, such as an `upstream_attestation.refresh_interval`, are not
  kept.

For an xAI base URL it writes the same shape with no `upstream_attestation`.
It refuses any other upstream.

`tee compose --config` puts the file in the `NODE_CONFIG_YAML` block. It
refuses a config that:
- holds a credential: a value under a key such as `api_key` or `token`, or a
  URL carrying a username, password, query string or a key-shaped path segment
  (a UUID, or a long run of mixed letters and digits), the places paid RPC
  endpoints put their key;
- contains a `$`: dstack expands `${VAR}` after it measures the compose, so a
  `$` would be an unmeasured value;
- does not load, read without this shell's `NODE_*` overrides, since the CVM
  has none of them;
- does not fit the compose, including a `--gpu` compose with a dataflow other
  than `sealed_local`.

Run against an existing compose, it replaces only the block, keeps the file's
image, and saves the previous file beside it. Re-run it after each config
change.

**The prompt cache is per payer.** Tinfoil partitions its prompt cache by API
key plus a `user_cache_secret`, and all your payers share your key, so the
node always sets that secret itself. It is an HMAC, under a key the node
generates at start, of the current hour, the payer's address and any
`user_cache_secret` the payer sent. The result:
- Within an hour, a payer's requests, and every round of its tool loops, share
  one cache.
- Two payers never share one, even if they send the same string, so no payer
  can learn from cache timing what another sent.
- A payer that wants separate caches, such as an app serving several users
  from one wallet, sends a different value for each.
- The payer's own value never reaches Tinfoil.
- Tinfoil sees one value per payer per hour. It can group a payer's requests
  within that hour, and not across hours or node restarts. At each hour the
  payer's next request misses the cache once.

A request with no admitted payer gets a random secret, and so never hits the
cache.

**Cached input is cheaper on some models.** Tinfoil charges a cached-input rate
on four models (DeepSeek V4.1 Flash, GLM-5.3, Inkling 2 and Kimi K3.1 Pro, as
of 2026-11-29; see [tinfoil.sh/pricing](https://tinfoil.sh/pricing)). Pass it
on with each model's `cache_read_rate`. Without it, cached reads bill at your
full `input_rate`. A hit needs a shared prefix of a few thousand characters,
and Tinfoil evicts an unused prefix within minutes, so long conversations and
tool loops are what benefit. The node bills cached tokens from
`usage.prompt_tokens_details.cached_tokens`, which Tinfoil reports on all four,
streamed or not, and charges at the same split. To re-check a model before you
set its rate, run `TestTF_KeyedPromptCache` (in
`internal/upstreamattest/tinfoilprobe`, with `TINFOIL_API_KEY` and
`ZS_TF_CACHE_MODEL`).

**`llama3-3-70b` has no Responses API on Tinfoil.** Every other chat model on
the router serves `/v1/responses`; that one's enclave does not expose the path
and answers 404. Tinfoil's `/v1/models` lists each model's `endpoints`. The
node checks the route for every model you declare, and refuses to start,
naming the model, if one lacks it. If you serve `llama3-3-70b`, set
`llm.openai.translate_responses_to_chat: true`. That applies to every model on
the node, and costs Responses callers the reasoning-effort setting.
(`previous_response_id` continuation is already off under
`attested_passthrough`, which forces `store: false`.)

What it does **not** check: there is no per-response receipt. The node
verifies the router; the router verifies the model enclaves it forwards to,
and that second appraisal is Tinfoil's, not ours. Most model enclaves'
configs are endorsed by Tinfoil's config registry, under a signing key Tinfoil
holds, rather than by a Sigstore-signed GitHub release; the config itself is
carried in the enclave's attestation. How the router appraises those enclaves
has not been measured. It was weaker than the node's appraisal of the router
at router v0.0.179, before the registry, when:
- it accepted any signed release of a model's repository from the last seven
  days, an older one included;
- it held AMD hosts to a lower firmware floor. On 2026-11-29 some model
  enclaves, `gemma4-31b` among them, ran AMD firmware below fixes AMD has
  published;
- a model enclave that failed a re-check kept serving until its last good
  check expired;
- the router did not check the GPU evidence a model enclave publishes. The
  enclave checks its own GPUs once, at boot, with NVIDIA's verifier.

Attached files go to Tinfoil's `doc-upload` enclave, and Tinfoil's own web
search to its `websearch` enclave. The node strips vendor web-search fields
unless you price `web_search`.

At boot any failure, an outage included, stops the node starting. After that,
a refresh that cannot reach the router (a network error or a 5xx) or fetch
AMD's or Intel's revocation data keeps the lease standing for up to eight
refresh intervals from the last good appraisal, which is two hours at the
default 15m, and never more than 24 hours. Any other failure, a 4xx from the
router included, revokes it at once. A revoked lease comes back at the next
refresh that passes.

A router release brings a new TLS key, and requests fail the pin from the
release until the next refresh appraises it and re-pins: up to one
`refresh_interval`. A router moved back to an older release stays refused until
the node restarts or the router reaches a release at least as new.

**Before you serve payers through Tinfoil, check your Tinfoil agreement.** Their
terms restrict reselling access to the Services without a written agreement.

#### Tinfoil's gateway as the upstream

`protocol: tinfoil-gateway/v1` points the node at Tinfoil's inference gateway,
`llm.openai.base_url: https://inference-gateway.tinfoil.sh/v1`, with the same
Tinfoil API key. Under `tinfoil/v3` the node checks the router, and the router
checks the model enclaves under Tinfoil's policy. Here the node checks each
model enclave itself, and seals every prompt so only an enclave it checked can
read it. The gateway relays ciphertext. `require_model_repos` names the
config-registry projects (`tinfoil-inference/<name>`) your models' enclaves
must run.

What the node checks at boot and at every `refresh_interval`:

- **The catalog.** The gateway's `/catalog` lists each model's project and the
  hosts of its enclaves. The node reads it as a list of hosts to ask and
  nothing more: each enclave's own document says what it runs. A model the
  catalog serves from a project outside `require_model_repos` is refused.
- **Every enclave the catalog lists, up to 64 per model.** The gateway serves
  a request only at the enclave it picks, so the node checks all of them, not
  a sample. The gateway relays the enclave's
  attestation for a fresh nonce of the node's. The node checks:
  - the hardware, Intel or AMD:
    - on Intel TDX, a quote chained to Intel through Intel's PCS at an
      up-to-date TCB, not a debug guest, with RTMR0–3 zero and no owner
      fields;
    - on AMD SEV-SNP (Turin C1, EPYC 9005; other Turin parts, Turin Dense
      included, are refused until a release pins a floor for them), a
      report signed by the chip's key,
      which chains to AMD's Turin root that this release pins, and checked
      against AMD's revocation list. The guest must not permit debug or a
      migration agent, and the host must report its memory alias check
      complete and IOMMU write safety. Its firmware, and the firmware it was
      launched on, must be at or above this release's floor (SNP 7 and
      microcode 0x75, AMD-SB-3038 and AMD-SB-3055) or Tinfoil's, whichever is
      higher, and must not be provisional. Turin hosts on older firmware are
      refused;
  - the enclave's config: endorsed by Tinfoil's config registry under the
    registry key this release pins, logged in Rekor, timestamped, and approved
    within the last seven days. Its hash must equal the quote's MRCONFIGID on
    Intel, or the report's HOST_DATA on AMD, and its project must be in
    `require_model_repos`;
  - the runtime image: the measurement must equal the one a Sigstore-signed
    release of Tinfoil's `cvmimage` predicts, at the version the config names;
  - the platform: Tinfoil's signed platform endorsement for that machine, and
    on AMD the guest and firmware settings it names for the machine's class;
  - each container the config runs: its image digest must carry a signed
    build provenance from the repository and commit the config names;
  - the key it publishes for sealing prompts (HPKE), which the quote commits
    to. An enclave publishing none is refused;
  - every NVIDIA GPU the model runs on. The enclave collects each GPU's signed
    measurement report for the node's nonce, and the quote commits to them.
    The node checks:
    - that each report is signed by its GPU's key, which chains to NVIDIA's
      device root that this release pins. The report must carry the
      certificate's firmware digest (FWID), and no GPU may be listed twice;
    - that every measurement matches the reference values NVIDIA signs for
      the GPU's driver and VBIOS, fetched from NVIDIA's RIM service and
      checked against NVIDIA's RIM root, which this release also pins;
    - that no certificate behind the GPU or the reference values is revoked,
      using NVIDIA's OCSP responder;
    - that the GPUs cannot pass data between them in the clear. A Hopper
      enclave must have exactly one GPU, because Hopper GPUs send traffic
      over NVLink unencrypted unless they run in protected-PCIe mode, and
      that mode also needs its NVSwitches checked. A Blackwell enclave may
      have any number of GPUs, since Blackwell encrypts NVLink inside the
      confidential VM.

    This matches the GPU firmware to NVIDIA's signed reference values. It
    cannot match it to public source, because NVIDIA's firmware is closed.
    The driver must be at or above this release's floor for its branch, the
    fixes NVIDIA's December 2026 bulletin names: 580.196.11 on R580,
    595.112.13 on R595 and 620.70.10 on R620. A driver on any other branch is
    refused. Without the floor, a GPU rolled back to an older driver would
    still pass, because NVIDIA keeps publishing signed reference values for
    old drivers. Every GPU behind Tinfoil on 2026-12-14 ran 595.112.13.
    There is no VBIOS floor.
    The GPU report is not bound to the CPU it sits beside, so the node
    relies on the checked enclave code to collect it from its own GPUs.
- **AMD enclaves below the firmware floor are refused**, so a model's prompts
  go only to its Intel enclaves and its up-to-date AMD ones. On 2026-12-10
  some of Tinfoil's Turin hosts ran SNP 5, among them the only one serving
  `inkling-2-small`, which therefore cannot be declared until Tinfoil updates
  it: boot refuses it. `zs-node init` leaves out such a model.

Boot needs at least one admitted enclave for every model you declare, and
refuses otherwise, naming the model. After boot a model whose enclaves all
fail drops out on its own: it leaves `/v1/models` and `/v1/zs/details` and its
reserves are refused, with a WARN naming it, while the other models keep
serving. The node stops serving altogether only when no enclave of any model
is left. An enclave the catalog still lists but the gateway cannot reach is
kept for up to eight refresh intervals from its last good check, two hours at
the default 15m; one the catalog drops is dropped at the next refresh. The
same holds when Intel's, AMD's or NVIDIA's services cannot be reached: an
admitted enclave stays admitted up to the same limit, and no new one is
admitted until they answer.

The node reaches NVIDIA's RIM service (`rim.attestation.nvidia.com`) and
OCSP responder (`ocsp.ndis.nvidia.com`) over HTTPS. It fetches each driver
and VBIOS RIM once per process, and keeps each OCSP answer for the day it is
valid. Neither service needs a key today. Outside a dstack CVM, a key set in
`NODE_NVIDIA_ATTESTATION_KEY` is sent to the RIM service. The dstack compose
does not pass that variable through yet, so if NVIDIA starts requiring a key,
a release has to add it there.

Per request, the node picks one admitted enclave of the model, seals the body
to its key, and reads the reply only once it decrypts:

- A reply that ends early fails the request, because the encryption cannot
  tell a reply cut between two chunks from a whole one. A chat stream must end
  with `[DONE]`; a Responses stream with `[DONE]` or its final event
  (`response.completed`, `response.incomplete`, `response.failed` or `error`),
  which is how vLLM ends one; anything else must be complete JSON. The payer
  is charged nothing for it.
- A reply the node cannot trust (cut short or failing to decrypt) is not
  retried: a retry would run the inference again at your cost, and the
  failure may be tampering.
- The gateway's own errors keep their status and `Retry-After`, and lose
  their body. A 429, 502, 503 or 504 is then retried as for any upstream.
- When the gateway asks for the request to be sealed for another enclave
  (412), which it does whenever the node's choice is not its own, the node
  follows only to an enclave it admitted for the model, at most three times.
  It never seals for an enclave it did not admit, so a request the gateway
  routes to a refused enclave (an AMD host below the floor) fails, at zero
  cost. The gateway tends to route all
  of a model's requests to one enclave, so for such a model every request
  fails, and boot does not notice: send each declared model a real request
  after deploying.
- When an enclave's key no longer matches its document (it was redeployed
  since the last check), the node retries once on another enclave it admitted.
  The gateway usually turns that retry back to the redeployed enclave, so the
  model's requests fail until the next `refresh_interval` checks it again.

`/v1/models` and the reservable set are the models with an admitted enclave,
so a declared model that has none is withdrawn rather than offered and refused
on every request. The node advertises `upstream_attested` on each model, and
the bundle's `upstream_attestation` lists every enclave it admitted
(`enclaves`), each of which a payer can re-check with their own nonce.

**What the gateway sees.** Each request carries, in the clear, the model, the
enclave chosen, and a cache prefix. The prefix is an HMAC of the
conversation's opening (its instructions, or its first message or input)
under a key derived from the same per-payer, per-hour secret as the router's
cache salt above. So at most Tinfoil can group one payer's requests within an
hour, and not across hours or restarts, as through the router; what it links
directly is the turns of one conversation. The gateway routes on that prefix,
so a conversation's turns go to the same enclave within the hour and share
its cache. The gateway sees the size and timing of each request, and never
the prompt or the reply.

**The quick path** is the router's with the gateway's base URL:

```bash
export NODE_LLM_OPENAI_API_KEY=<your Tinfoil key>
zs-node init --tee dstack-tdx --base-url https://inference-gateway.tinfoil.sh/v1 \
  --models gpt-oss-120b --operator-id <id> --node-id <next id> --no-chain --config config.yaml
zs-node doctor --config config.yaml --no-chain
zs-node tee compose --config config.yaml
```

The gateway refuses any request not sealed to an enclave, so `init` sends it
no inference and does not probe the models. It reads the gateway's catalog
and, for each model, which platform its enclaves run on (the attestation
documents need no key):
- it offers the catalog's chat models, by Tinfoil's public model list at
  `inference.tinfoil.sh/v1/models`. Without that list, name the models with
  `--models`;
- it leaves out a model with no Intel enclave, which boot would refuse, and
  refuses one named in `--models`;
- it takes each model's context window and image input from the catalog, and
  its source from its enclave config, as for the router;
- it writes `protocol: tinfoil-gateway/v1` and each model's project in
  `require_model_repos`, and adds `/v1` to a base URL given without a path.

It refuses a gateway without `--tee`, because the node uses the gateway only to
reach enclaves it appraises. A re-run with `--from` and no `--tee` keeps the
`tee:` block as written, so it offers only the models whose projects that
block lists; pass `--tee` to write the block again.

Before `tee compose`, check what `init` could not learn without a probe:
- the rates: it finds no list prices for the gateway, so set them from
  [tinfoil.sh/pricing](https://tinfoil.sh/pricing) plus your margin;
- the output ceilings it proposes;
- reasoning: it marks no model as a reasoning model. For one that is (such as
  `gpt-oss-120b`, the DeepSeek and Kimi models), add
  `context.reasoning.supported: true` under that model so tool rounds replay
  its reasoning;
- `/v1/responses`: it reads which models serve it from Tinfoil's model list,
  which can be wrong (on 2026-12-10 it listed the route for `llama3-3-70b`,
  whose enclave answers 404). Boot asks each model's enclave and refuses a
  model without the route, naming it; then set
  `llm.openai.translate_responses_to_chat: true` or drop the model.

`zs-node doctor` runs the same appraisal in its Upstream attestation section.
Its backend section sends no request through the gateway, since it cannot seal
one, and says so; the boot's usage and Responses-route checks run sealed, at
startup.

**Payers need a ZeroSignal SDK that speaks wire protocol 9.15** to read this
node's evidence, `tinfoil-gateway/v1` included. An older payer refuses it
(`aux_binding_mismatch`) and reads the node as unattested.

#### GPU (rung 3) is not this

The GPU path below is `nvidia-cc-*` and **has no verifier yet** — a proxy tags
it `verifier_not_implemented` and will not route `X-Zs-Require-TEE` traffic to
it. It is kept here as the reference for when that lands. Note also that H200
is Hopper, where GPU HBM is not encrypted, and that rung 3's
weights-measurement problem is unsolved on every platform.

**Use a CC-capable SKU** — TDX alone does not protect GPU HBM where inference
computation happens; you need both CPU TEE and NVIDIA GPU CC for the full
guarantee.

The `llm.local.models` config is a list of objects (per-model path,
context window, gpu_layers) and cannot be expressed cleanly via env
vars; a mounted `config.yaml` is required. Below the compose file is a
minimal config.yaml that goes alongside it.

**1. Build the GPU-bundled image.**

`llm.provider: local` exec-spawns `llama-server` as a child process
inside the zs-node container. The standard `zs-node` image (a
minimal scratch binary) does not include `llama-server` — you need a
GPU-enabled image that bundles both. Pre-built GPU images ship with
slice 7 of the local provider rollout
(`node/internal/llm/LOCAL_PROVIDER.md`); until then, build a custom
image from this `Dockerfile`:

```dockerfile
# Extend zs-node with a CUDA-enabled llama-server.
# Pin LLAMA_TAG to a tested release — it becomes part of the image
# digest that Phala burns into the TDX measurement.
ARG LLAMA_TAG=b5200

FROM ghcr.io/txnlab/zs-node@sha256:<ZS_NODE_DIGEST> AS zsnode

FROM nvidia/cuda:12.4-runtime-ubuntu22.04
ARG LLAMA_TAG
RUN apt-get update && apt-get install -y --no-install-recommends \
      curl ca-certificates unzip && \
    curl -fL -o /tmp/llama.zip \
      "https://github.com/ggerganov/llama.cpp/releases/download/${LLAMA_TAG}/llama-${LLAMA_TAG}-bin-ubuntu-cuda-x64.zip" && \
    unzip /tmp/llama.zip -d /tmp/llama && \
    install -m 755 /tmp/llama/build/bin/llama-server /usr/local/bin/llama-server && \
    cp /tmp/llama/build/bin/lib*.so /usr/local/lib/ && \
    ldconfig && rm -rf /tmp/llama /tmp/llama.zip && \
    apt-get purge -y curl unzip && apt-get autoremove -y
COPY --from=zsnode /app/zs-node /app/zs-node
COPY --from=zsnode /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
EXPOSE 9090
ENTRYPOINT ["/app/zs-node"]
```

Build it, push to your registry, record the resulting `sha256:` digest,
and use it in the compose file below.

**2. `docker-compose.yaml` — pinned by digest, not tag.**

A `model-init` service downloads the GGUF once to the persistent
encrypted volume on first boot, then exits. `zs-node` waits for it
before starting. On subsequent reboots the file is already present and
`model-init` exits immediately.

```yaml
services:
  model-init:
    image: alpine/curl@sha256:<DIGEST>
    entrypoint:
      - sh
      - -c
      - |
        MODEL=/models/Qwen2.5-14B-Instruct-Q4_K_M.gguf
        if [ -f "$MODEL" ]; then echo "model present, skipping"; exit 0; fi
        echo "Downloading model (~9 GB, one time)…"
        curl -fL --retry 5 -o "$MODEL" \
          ${HF_TOKEN:+-H "Authorization: Bearer $HF_TOKEN"} \
          "https://huggingface.co/bartowski/Qwen2.5-14B-Instruct-GGUF/resolve/main/Qwen2.5-14B-Instruct-Q4_K_M.gguf"
    environment:
      - HF_TOKEN=${HF_TOKEN:-}
    volumes:
      - models:/models

  zs-node:
    # GPU-bundled image from step 1 — includes llama-server.
    image: ghcr.io/txnlab/zs-node@sha256:<DIGEST>
    runtime: nvidia
    restart: unless-stopped
    depends_on:
      model-init:
        condition: service_completed_successfully
    environment:
      # Secrets via env (Phala encrypts at provisioning time).
      # Structured config goes via the mounted YAML.
      - NODE_CONFIG=/config/config.yaml
      - NODE_SERVER_LISTEN=0.0.0.0:9090
      - OPERATOR_SIGNING_MNEMONIC=${OPERATOR_SIGNING_MNEMONIC}
      - NODE_ZS_OPERATOR_ID=${NODE_ZS_OPERATOR_ID}
      - NODE_ZS_ESCROW_APP_ID=${NODE_ZS_ESCROW_APP_ID}
      - NODE_ALGOD_NETWORK=mainnet
      - NODE_TEE_MODE=nvidia-cc-tdx
      - NODE_TEE_ATTESTATION_EVIDENCE_CACHE_PATH=/data/attestation/last.json
    volumes:
      - ./config.yaml:/config/config.yaml:ro
      - zs-node-data:/data
      - models:/models
    ports:
      - "9090:9090"

volumes:
  zs-node-data: {}
  models: {}
```

**3. `config.yaml` — sits alongside the compose file.**

```yaml
zs:
  settlement_db_path: /data/settlement.sqlite
  model_pricing:
    qwen2.5-14b-instruct:
      input_rate: 0.20            # USD per 1M input tokens — set to your rate
      output_rate: 0.80
  model_context_windows:
    qwen2.5-14b-instruct:
      context_window: 32768
      max_output_tokens: 8192

llm:
  provider: local
  local:
    binary_path: /usr/local/bin/llama-server   # bundled in the GPU image above
    # host/port at defaults: 127.0.0.1:0 (OS-assigned ephemeral).
    # llama-server runs as a child process inside this container.
    models:
      - id: qwen2.5-14b-instruct
        model_path: /models/Qwen2.5-14B-Instruct-Q4_K_M.gguf
        context_window: 32768
        gpu_layers: 99
        extra_args:
          - --enforce-eager   # required while GPU CC + CUDA graphs disagree

tee:
  mode: nvidia-cc-tdx
  attestation:
    nras_url: https://nras.attestation.nvidia.com
    refresh_interval: 1h
    evidence_cache_path: /data/attestation/last.json
```

**4. Deploy.**

```bash
phala deploy \
  --name zs-node-gpu-1 \
  --instance-type tdx.small \
  --compose docker-compose.yaml \
  --image dstack-nvidia-0.5.12 \
  --no-dev-os \
  --listed \
  -e .env
```

> `phala cvms create --instance-type … --env-file …` is the pre-2026 CLI and
> no longer exists. Get `--name` right the first time: a rename is in the
> force-new column and moves the `app_id`, and with it the gateway hostname
> you register on chain.

**`--listed` defaults to OFF**, and it is the flag that gives your deployment a
page on Phala's trust center at `https://trust.phala.com/app/<app-id>` — Phala
re-verifying, independently of us, the same quote and event log your node
serves. The browser client links payers straight there from the attestation
badge, so without the flag that link dead-ends.

**It is force-new, like `--name`.** Adding it later is a new CVM — new
`app_id`, new gateway hostname, and a `baseUrl` to re-register on chain — not a
software update, and `phala deploy --cvm-id` is exactly the path that cannot
flip it. Get it right on the first deploy.

Confirm the state you are in afterwards. An omitted `--listed` on an in-place
update inherits the CVM's existing value rather than re-applying the default,
so a redeploy will not quietly un-list you, but that is current CLI merge
behavior rather than a guarantee:

```bash
phala cvms get --cvm-id zs-node-gpu-1 --json \
  | grep -E '"(listed|public_tcbinfo|public_sysinfo|public_logs)"'
```

Expect `"listed": true`. The grep prints `false` as readily, and prints nothing
at all if these fields are renamed or re-nested under a different
`--api-version`, so read the values rather than trusting the absence of alarm.

The three `--public-*` flags default **on**. They are what make
`https://<app-id>-8090.<gateway-domain>/` answer — Phala's node-information
page, listing your running containers and TCB info, offered as a second link
beside the trust center. Turning them off costs that link and nothing else: the
trust-center link is `--listed`'s, and the attestation is unaffected either way.

Phala provisions the CVM, the GPU is booted in CC mode, the compose
hash is bound into the TDX attestation report. The node mints its
in-memory sealing key on boot and binds attestation to it — no
on-chain step follows (see
[Identity](#identity-the-sealing-key)).

> **Iterating before committing to a CC SKU.** CC instances cost more
> than standard GPU instances. While iterating on the compose (model
> choice, context window sizing, image build), use a non-CC SKU with
> `tee.mode: stub` — the node boots, the full config path exercises, and
> the compose structure is validated. Switch to the CC SKU and
> `tee.mode: nvidia-cc-tdx` only when you're ready for real attestation.
> Do not run a non-CC SKU as a production TEE node: TDX alone does not
> protect GPU HBM, where the actual inference computation happens.

**5. Verify** with the [Verifying a deployment from outside the
CVM](#verifying-a-deployment-from-outside-the-cvm) checklist.

For ongoing dstack/Phala work, follow
[private-ml-sdk](https://github.com/Phala-Network/private-ml-sdk),
which is the open-source reference implementation ZeroSignal's confidential
mode is closely modeled on.

#### vLLM as a sidecar in the same CVM

vLLM running as a sibling container in the same Phala deployment shares
the TDX attestation boundary — same compose hash = same measurement, so
both containers are inside the CVM. Prompts never leave the CVM, so the
host cannot intercept them. They do not cross a Docker bridge either:
both services share one network namespace — held by a third, inert
container — and the node dials `127.0.0.1`, which the caveat below
explains is a requirement rather than an optimization.

> **The sidecar shape now ships, with one caveat and one gap.**
> `validateSealedLocal` accepts a **terminal runtime on a loopback
> `base_url`** — `kronk`, `lmstudio`, `llamacpp` — as a digest-pinned service
> in the same measured compose. A working, deployable example is
> `deploy/dstack/docker-compose.gpu.yaml.example`.
>
> A same-CVM sidecar is **not** `attested_passthrough` — nothing leaves the
> enclave, so `upstream_base_url` would name a party that reads nothing. It is
> `sealed_local`.
>
> **The caveat: use `network_mode`, not a bridge hostname.**
> `http://vllm:8000` is refused. `isLoopbackBackend` requires a host that
> resolves to a loopback literal, because overstating locality is the direction
> that breaks the claim. Share one namespace between the two services and dial
> `127.0.0.1`; the engine binds loopback, so it is unreachable from the gateway
> by binding rather than by policy.
>
> **Neither the node nor the engine may own the namespace. Give it to a third,
> inert container and have both join.** Docker resolves the target's network
> sandbox at container start and builds a new one each time the **owner**
> restarts. The asymmetry is the whole reason this matters: an owner restart
> strands every joiner in a namespace that no longer exists, while a joiner
> re-resolves the owner's current sandbox on each of its own starts and costs
> nobody anything. And a stranded joiner never recovers on its own — its process
> is healthy, so its `restart:` policy never fires and nothing re-resolves.
>
> Both real services restart in normal operation, so neither can hold it:
>
> * **Node owns.** It exits on every boot until its on-chain record exists, and
>   again whenever the engine is not yet listening. The first restart orphans
>   the engine for good.
> * **Engine owns.** It carries a restart policy for a reason. On 2026-09-02 a
>   GPU MMU fault (NVRM Xid 31) killed it, Docker restarted it, and the node was
>   left holding a dead namespace — reporting `running`, serving nothing,
>   unreachable from the gateway, with nothing wrong in either log.
>
> So the owner is a `registry.k8s.io/pause` container: the same thing Kubernetes
> puts in every pod, a small static binary that calls `pause(2)` and reaps
> orphans. It opens no socket, reads no volume, and touches no GPU, so there is
> nothing in it that can fail. Both real services carry
> `network_mode: "service:<holder>"`, and whichever one crashes rebuilds only
> itself and rejoins a namespace that never went away.
>
> It also narrows one hazard: with both real services joining, the daemon
> refuses **either** of them a `ports:` list. Read that as a second line of
> defence rather than the guarantee — the holder still carries a ports list and
> nothing polices it, so what actually keeps the engine's unauthenticated admin
> API off the gateway is its **loopback bind**. A published port DNATs to the
> sandbox's `eth0` address, which a loopback-bound listener never sees.
>
> The residual failure is the holder restarting, and it looks nothing like the
> failure this shape replaced. Both joiners hold a reference to the same
> namespace, so the kernel keeps it alive and the two stay in it together —
> `lo` is untouched and the node reaches the engine as before. What they lose
> is `eth0`. So do **not** look for `connection refused` on `127.0.0.1`; the
> tell is the inverse, loopback fine and everything external broken:
> `self-eviction check inconclusive (chain read failed)` every five minutes
> beside a gateway serving empty replies. Nothing self-heals — a transport
> error is inconclusive to the self-watch, so no process exits and
> `restart: always` never fires. Recovery is a CVM restart, which recreates all
> three through compose, in dependency order, and moves no measurement.
>
> **The gap: vLLM itself has no provider yet.** `openai_passthrough` at a
> loopback port cannot stand in for one — it is opaque and may forward onward,
> and a local relay to a hosted API looks identical from the node. Until a
> vLLM-shaped provider lands, run one of the three runtimes above. The compose
> below is kept as the shape a vLLM sidecar will take, with the `provider:` line
> the part that is still owed.

**What the compose will look like when a vLLM provider ships.**

```yaml
services:
  # zs-node FIRST: attest.ExtractComposeSkeleton lifts the first `image:` in the
  # document as the operator-varying node image and preserves every later one
  # verbatim, so reordering these services matches no published skeleton.
  zs-node:
    # Standard zs-node image — no llama-server needed alongside vLLM.
    image: ghcr.io/txnlab/zs-node@sha256:<DIGEST>
    restart: unless-stopped
    # Joins the holder rather than the engine, and does not own a namespace
    # itself — see the caveat above. A joining service cannot declare `ports:`:
    # the daemon refuses the combination at container creation ("conflicting
    # options: port publishing and the container type network mode"), though
    # `docker compose config` accepts it and exits 0.
    network_mode: "service:netns"
    depends_on:
      - netns
      - vllm
    environment:
      - NODE_CONFIG=/config/config.yaml
      - NODE_SERVER_LISTEN=0.0.0.0:9090
      - OPERATOR_SIGNING_MNEMONIC=${OPERATOR_SIGNING_MNEMONIC}
      - NODE_ZS_OPERATOR_ID=${NODE_ZS_OPERATOR_ID}
      - NODE_ZS_ESCROW_APP_ID=${NODE_ZS_ESCROW_APP_ID}
      - NODE_ALGOD_NETWORK=mainnet
      # dstack-tdx, not nvidia-cc-tdx — see the config.yaml note below on why
      # the sidecar arm is gated on modes with a measured compose.
      - NODE_TEE_MODE=dstack-tdx
      - NODE_TEE_ATTESTATION_EVIDENCE_CACHE_PATH=/data/attestation/last.json
    volumes:
      - ./config.yaml:/config/config.yaml:ro
      - zs-node-data:/data

  # The namespace holder. Owns nothing else and does nothing else; it exists so
  # that neither service that CAN crash owns the namespace both depend on.
  # Digest-pinned like the others, because the skeleton preserves it verbatim.
  netns:
    image: registry.k8s.io/pause@sha256:<DIGEST>
    restart: always
    # The only published port in the document, and it is the NODE's listener.
    # This is also the ONE ports list the daemon does not police — both real
    # services are joiners and are refused one outright, while this service is
    # the owner. Keep it to 9090; what makes a mistake here survivable is the
    # engine's 127.0.0.1 bind below, not this list.
    ports:
      - "9090:9090"

  vllm:
    image: vllm/vllm-openai@sha256:<DIGEST>
    runtime: nvidia
    restart: unless-stopped
    # Joins the holder, so 127.0.0.1:8000 IS this process from the node's side.
    # A bridge hostname such as http://vllm:8000 is refused: isLoopbackBackend
    # requires a host that resolves to a loopback literal.
    network_mode: "service:netns"
    depends_on:
      - netns
    command:
      - --model
      - /models/hf-cache/models--Qwen--Qwen2.5-14B-Instruct/snapshots/<SNAP>
      - --enforce-eager   # required for GPU CC mode (§ Common deployment pitfalls)
      - --host
      - 127.0.0.1
      - --port
      - "8000"
    environment:
      - HF_TOKEN=${HF_TOKEN:-}
      - HF_HOME=/models/hf-cache
    volumes:
      - models:/models

volumes:
  zs-node-data: {}
  models: {}
```

```yaml
# config.yaml — provider name is TBD pending the new provider implementation
llm:
  provider: local_vllm
  local_vllm:
    # Loopback, because the engine and the node share one network namespace.
    base_url: http://127.0.0.1:8000/v1

tee:
  # NOT nvidia-cc-tdx, which this example used to show. The loopback-sidecar
  # arm is gated on modes that have a measured deployment artifact covering the
  # engine — dstack hashes the whole compose into RTMR3, and nvidia-cc-* has no
  # compose document at all, so a sidecar there would be measured by nothing.
  # See sealedLocalMeasuresSidecar in internal/config/config.go.
  mode: dstack-tdx
  # sealed_local, not attested_passthrough: the sidecar is inside the
  # measurement, so nothing leaves the enclave and there is no upstream to
  # name. It is also the default, and is written out here only because
  # getting this line wrong is the interesting mistake.
  dataflow: sealed_local
  attestation:
    # No nras_url. validateTEE requires it only for the nvidia-cc-* modes,
    # and this block is dstack-tdx; under dstack the local guest agent is
    # the whole evidence path.
    refresh_interval: 1h
    evidence_cache_path: /data/attestation/last.json
```

Notes that apply once the provider ships:

- **`--enforce-eager` is mandatory.** GPU CC + CUDA graph compilation
  conflict — same as the pitfall above for llama.cpp.
- **Model download.** vLLM pulls from HuggingFace at startup into
  `HF_HOME`. Mount a persistent volume there to avoid re-downloading on
  restart. Pass `HF_TOKEN` for gated models. Pre-downloading to a pinned
  snapshot path (as in the command above) makes the model hash part of
  the attested compose.
- **VRAM overhead.** vLLM needs more headroom than llama.cpp for the
  same model (PagedAttention KV cache + activation memory). Check the
  CC bounce-buffer note in [§Troubleshooting](#troubleshooting) if you
  hit OOM.
- **Pin both images by digest.** The vLLM image is part of the compose
  hash that Phala burns into the TDX measurement alongside zs-node.

**In the meantime:** use the llama.cpp recipe above. For workloads that
specifically need vLLM (tensor parallelism across multiple H100s,
AWQ/GPTQ quantization) and can't wait for the provider, run without TEE
mode on standard GPU infrastructure with `llm.provider: openai_passthrough`
— that trades the attestation guarantee for flexibility.

### Azure NCC H100 v5 (TDX + GPU CC)

Azure NCC H100 v5 is the AKS / VM offering with TDX hosts and H100
GPUs in CC mode. This path is best when you want managed Kubernetes or
need region-specific data residency.

**1. Provision a confidential VM from the NCC H100 v5 SKU** with a
confidential-OS image. Use the `az` CLI; Azure publishes these images
under the "Confidential Ubuntu" series. Pin the image version
deterministically — `latest` is **not** safe in TEE mode because the
image's measurement is what gets attested.

```bash
RG=zs-node-tee
LOCATION=eastus2
NAME=zs-node-01
az group create -n "$RG" -l "$LOCATION"

# Replace <publisher>:<offer>:<sku>:<version> with a *pinned* version
# from `az vm image list --publisher Canonical --offer ... --all`.
# See https://learn.microsoft.com/en-us/azure/confidential-computing/
# for the current image catalogue.
az vm create \
  --resource-group "$RG" \
  --name "$NAME" \
  --image <pinned-confidential-ubuntu-image> \
  --size Standard_NCC40adis_H100_v5 \
  --security-type ConfidentialVM \
  --enable-secure-boot true \
  --enable-vtpm true \
  --os-disk-security-encryption-type DiskWithVMGuestState \
  --admin-username zsnode \
  --generate-ssh-keys
```

The `--security-type ConfidentialVM` + `--os-disk-security-encryption-type
DiskWithVMGuestState` flags are what give you TDX-attested measurement
of the OS disk. Without them you have a standard NCC VM that runs H100
in CC mode but does not satisfy ZeroSignal's CPU TEE requirement (the host
operator can still read CVM memory).

**2. Verify TDX + GPU CC at boot.** SSH in and confirm:

```bash
dmesg | grep -i tdx                # "TDX enabled" / TDX guest interrupts
ls -l /dev/tdx_guest               # device node exposed
nvidia-smi conf-compute -f         # "Confidential Compute Mode: ON"
nvidia-smi --query-gpu=name,driver_version --format=csv
# H100 80GB HBM3, 535.x or newer
```

If `conf-compute -f` reports `Off`, the GPU was provisioned without
CC enabled — you need a fresh VM, not a reboot.

**3. Install zs-node into the CVM.** Either:

- Pull the published Docker image (with `--security-opt
  no-new-privileges:true` and a digest pin), or
- Build from source (see [`operator-guide.md` Option B](./operator-guide.md#option-b--bare-metal-binary)).

The Phala compose example above translates 1:1 to Docker on Azure;
the only change is using the host's NVIDIA runtime rather than
Phala's bundled one.

**4. Configure with `tee.mode: nvidia-cc-tdx`** using the same
`config.yaml` shape shown in the [Phala recipe](#phala-cloud--dstack).
Persistent data disks **must** be confidential-disk-encrypted, not
standard SSD — bind-mount paths from a non-encrypted disk expose the
settlement ledger and cached evidence to the host.

**5. Run the local inference engine inside the same CVM** — either
the supervised `LocalLlamaProvider` (which spawns its own
`llama-server`) or vLLM with `--enforce-eager`.

**6. Verify** with the [Verifying a deployment from outside the
CVM](#verifying-a-deployment-from-outside-the-cvm) checklist.

Azure-specific notes:

- TDX support requires a recent kernel (≥ 6.5 with the
  Azure-published patches at time of writing). The confidential
  Ubuntu image ships this; standard Ubuntu does not.
- AKS confidential pools support the same SKU with the
  [`AzureKubernetesService.UseTDX`](https://learn.microsoft.com/en-us/azure/aks/confidential-containers-overview)
  feature flag — pod measurement replaces VM measurement, but the
  node's config is unchanged.
- Egress to NRAS (`nras.attestation.nvidia.com`) is required for the
  EAT verification step; if your VNet has restrictive NSGs, allow
  outbound 443 to NVIDIA.

### Bare-metal SEV-SNP and GCP H100

Both are supported in principle and the configuration is identical to
the recipes above (`tee.mode: nvidia-cc-snp` for SEV-SNP). The deploy
mechanics differ:

- **Bare-metal SEV-SNP** — provision EPYC Genoa or Milan with SEV-SNP
  enabled in BIOS. Use a CVM-aware hypervisor (KVM with the
  upstream SEV-SNP patches, or a vendor distribution). H100 in CC mode
  is bound at host-level GPU configuration.
- **GCP H100 confidential** — currently in preview; instance type
  `a3-confidential-highgpu-8g` (or whichever ships when you read this).
  TDX-based; identical config to the Azure recipe.

For these paths, refer to your platform's confidential-VM
documentation for the boot and disk-encryption setup. The zs-node
configuration is unchanged.

## Verifying a deployment from outside the CVM

Once the node is up, run this checklist from a workstation that is
**not** the CVM host. The point is to confirm what a third party
sees — if any of these steps surface inconsistent data, the operator
cannot serve TEE-required traffic until it's fixed.

The checklist also doubles as the manual smoke test the ZeroSignal team
runs against new node releases.

```bash
NODE_URL=https://your-node.example.com  # operator-facing base URL
```

**1. Capability advertisement.**

```bash
curl -s "$NODE_URL/v1/zs/details" | jq .tee
```

Expected:

```json
{
  "mode": "nvidia-cc-tdx",
  "attested_at": "2026-04-29T12:34:56Z",
  "evidence_url": "/v1/zs/attestation"
}
```

`mode` should match what you set in `tee.mode`. `attested_at` should
be within the last `2 × refresh_interval` seconds — anything older
means the refresh loop is wedged. `evidence_url` is `/v1/zs/attestation`
in v1.

**2. Evidence bundle is fetchable and well-formed.**

```bash
curl -sf "$NODE_URL/v1/zs/attestation" | jq .
```

Expected: HTTP 200 plus the bundle JSON (see zerosignal's SPEC.md §3e for
the canonical shape). If you get `503 stale_attestation` the refresh
loop is stalled; if you get `503 attestation_unavailable` the
cold-start refresh hasn't landed yet (give it
`tee.attestation.refresh_interval` seconds and try again); if you
get `404 attestation_disabled` the node is not running in TEE mode.

**3. `node_pubkey` matches the advertised sealing key.** The binding
target is the node's current **ephemeral age recipient** — the key
requests are actually sealed to.

```bash
ADVERTISED=$(curl -s "$NODE_URL/v1/zs/details" | jq -r .ephemeral_age_pubkey)
BUNDLE=$(curl -s "$NODE_URL/v1/zs/attestation" | jq -r .node_pubkey)
[ "$ADVERTISED" = "$BUNDLE" ] && echo "match" || echo "MISMATCH: $ADVERTISED vs $BUNDLE"
```

Fetch both in quick succession. The key rotates every 20 minutes and
evidence is re-minted on each rotation, so two calls straddling a
rotation can disagree harmlessly — re-run before investigating.

A persistent divergence across several retries means the node is
advertising one sealing key and attesting a different one — the node is
serving evidence it cannot honour, and a proxy will refuse it. Check the
node's logs for a failed re-mint around the last rotation.

**4. ReportData binding is internally consistent.**

```bash
NODE_PUBKEY=$(curl -s "$NODE_URL/v1/zs/attestation" | jq -r .node_pubkey)
OPERATOR_ID=$(curl -s "$NODE_URL/v1/zs/attestation" | jq -r .operator_id)
EXPECTED=$(printf '%s' "$NODE_PUBKEY" | { cat; printf '%016x' "$OPERATOR_ID" | xxd -r -p; } \
  | openssl dgst -sha256 -binary | base64)
ACTUAL=$(curl -s "$NODE_URL/v1/zs/attestation" | jq -r .report_data)
[ "$EXPECTED" = "$ACTUAL" ] && echo "match" || echo "MISMATCH"
```

This is the same `SHA-256(NodePubkey || be64(OperatorID))` check the
proxy verifier runs (see zerosignal's TEE.md §4.2). A mismatch means the
node's bundle generator has a bug — file an issue against
`node/internal/tee`.

**5. Proxy verifier accepts the operator.**

Spin up a zs-proxy pointed at the same operator registry. Watch
the proxy logs for the per-operator probe:

```bash
zs-proxy start --foreground --config ./proxy-config.yaml 2>&1 | grep -i tee
```

An attested node logs nothing at WARN level. `operator attestation
passed but is not attested for routing` means the evidence verified but
the guest image or compose did not match a published release, so the
node gets no TEE-required traffic (see
[Unpublished shapes](../deploy/dstack/README.md#unpublished-shapes)). Any
`operator attestation verification failed` line carries the failure
tag (`key_binding_mismatch`, `vendor_chain_invalid`,
`nras_unreachable`, etc. — see zerosignal's TEE.md §4.3 for the full set).

**6. End-to-end Require-TEE request lands.**

```bash
curl -s -X POST "$PROXY_URL/v1/chat/completions" \
  -H 'Content-Type: application/json' \
  -H 'X-Zs-Require-TEE: nvidia-cc' \
  -d '{"model":"<your-model>","messages":[{"role":"user","content":"hello"}],"max_completion_tokens":32}'
```

Expected: a normal chat completion. `503 service_unavailable
no_tee_capacity` means the proxy counts no operator advertising your
model as attested — because step 5 failed, or logged the not-attested
WARN. `curl -s "$PROXY_URL/v1/zs/operators"` shows `verified` and
`attested` per node.

**7. Operator dashboard surface.**

Open the operator UI; your node should show a neutral **"claims TEE"**
badge next to its advertised mode, and the retention chip beside it.
Confirm the detail card lists the same `mode` and `attested_at` you saw
in step 1. If the badge is missing but steps 1-6 pass, suspect CORS /
port firewall between the dashboard host and the operator's
`/v1/zs/details`.

**That badge is deliberately not a verdict, and reading it as one is the
mistake this step exists to prevent.** The dashboard has no verifier — it
reads `tee.mode` off `/v1/zs/details` and nothing more — so a stub node
renders exactly the same badge as an attested one. It used to render a
green shield, which said "attested" about something nothing had checked.
The verdict lives in step 5 (a proxy's own verification) and step 6 (a
request that only lands if a payer holds a passing verdict); this step
only confirms that your advertisement reaches a browser at all.

### Proving the checks actually fire (maintainers)

Steps 1-7 are the happy path, and **a check that has only ever passed is
a check you have watched do nothing.** These five cases each make a
specific rule refuse, and they exist because every one of them is
well-formed: nothing crashes, nothing logs an error node-side, and the
only difference is a payer quietly declining to route.

This is a release-time exercise for maintainers, not something an
operator needs. Cases 1, 2 and 4 are each a redeploy, so budget four or
five deploys.

| # | Do this | Must produce |
|---|---|---|
| 1 | Edit one character of a **comment** in the compose, redeploy | `compose_hash` moves, and so does the skeleton digest — the node stops matching |
| 2 | Edit the **`NODE_CONFIG_YAML` body only**, redeploy | `compose_hash` moves, skeleton digest does **not** |
| 3 | Add a `NODE_*` name to the environment mapping | `allowed_envs` gains it; the policy refuses with `env_not_allowed` |
| 4 | Deploy **without `--no-dev-os`** on a throwaway CVM | `root_backdoor_env` |
| 5 | Point at a dev guest image (`dstack-dev-0.5.9`) | refused by `trusted_os_images` alone |

Read each with `zs-proxy tee inspect <url> --chain`.

Three of them are worth more than the others, for reasons that are not
obvious from the table:

- **Cases 1 and 2 are the pair, and neither means anything alone.**
  Together they are the entire justification for the release lists: the
  comment edit proves comments are inside the hashed skeleton (a claim
  the docs make in several places and that no unit test pins, because the
  fixtures contain no comment lines), and the config edit proves the
  config block is genuinely lifted out — which is what makes editing your
  own configuration free rather than a re-allowlisting event for every
  payer. **This is the one property that cannot be tested without two
  real deployments.**
- **Case 4 is the highest-value single test here.** It is the attack the
  rule was written for, and it is reachable by an operator who simply
  omits a flag: the Phala CLI hunts `~/.ssh/*.pub` and ships one as
  `DSTACK_AUTHORIZED_KEYS`, which the guest boot script installs for
  root. Every other check passes identically on that CVM.
- **Case 5 has exactly one thing standing behind it.** A quote taken on a
  dev guest image satisfies the chain, the replay, the binding, and the
  content policy — `trusted_os_images` is the only rule that catches it,
  so it is the only rule whose absence is invisible.

Expect `pre_launch_script` to refuse your **first** deploy; that is
normal and has its own section under Troubleshooting.

## Day 2 — operations

### Rotate the sealing key — automatic

The sealing key rotates itself every 20 minutes and the node re-mints
attestation evidence bound to each new key. No maintenance window, no
on-chain call, no operator action.

To rotate the hot **signing** key — which signs the ephemeral
advertisement and tickets — follow
[`operator-guide.md`](./operator-guide.md#rotate-the-signing-key);
confidential mode adds nothing to it.

### Tune the refresh cadence

The default `refresh_interval: 1h` is the recommended starting point.
Tighten it (e.g. `15m`) if:

- You're running a deployment with very strict freshness SLAs.
- NRAS load is not a concern (you have an enterprise rate budget).

Loosen it (e.g. `4h`, `12h`) if:

- You're seeing rate-limiting from NRAS.
- Your deployment is stable enough that hourly evidence is overkill.

The node's stale-evidence threshold is `2 × refresh_interval`, so a
loose interval also widens the window during which a network blip
between the node and NRAS would force a stale-attestation 503 response.

### Monitor stale evidence

Two metrics matter:

- **Time since last successful refresh** — the node should mint fresh
  evidence on roughly the configured cadence. Drift means NRAS is
  unreachable, the GPU's CC subsystem returned an error, or the
  underlying nvtrust SDK is broken.
- **Proxy verification verdict** — a properly-configured proxy will log
  whether your evidence verified, and if not, with what tag
  (`vendor_chain_invalid`, `key_binding_mismatch`,
  `nras_unreachable`, etc.). Subscribe to operator-side telemetry from
  your proxy.

## Monitoring

The standard
[`operator-guide.md` monitoring section](./operator-guide.md#monitoring)
applies. Confidential mode adds two endpoints to dashboard:

| Endpoint | What to watch |
|---|---|
| `GET /v1/zs/attestation` | Should respond `200` with a `generated_at` newer than `2 × refresh_interval`. A `503 stale_attestation` means refresh has been failing. |
| `GET /v1/zs/details` (the `tee` field) | Should report your configured mode and an `attested_at` matching the most recent successful refresh. |

If your reverse proxy / load balancer fronts the node, expose
`/v1/zs/attestation` to the public internet — proxies reach it
during their per-operator details poll and need it for the verifier to
function.

## Troubleshooting

### Payers refuse a node that boots and attests, on an instance size or GPU

Payers compare the quote's boot registers (`MRTD`, `RTMR0`–`RTMR2`) with values
we measured for each OS image, and `RTMR0` changes with the instance size. The
measured pairs are `dstack-0.6.4` and `dstack-0.6.5` on `tdx.small` and
`tdx.large`. `dstack-0.5.9`, `dstack-0.5.12` and `dstack-0.6.1` are not trusted
at all: Phala's earlier KMS, whose root key leaked, keyed the nodes on them. A
node keyed by that KMS is refused on a trusted image too, since payers check the
KMS its boot record names; `zs-proxy tee inspect <url>` reports it on the
`key-provider:` line. A node on any other size, or on
`dstack-nvidia-0.5.12` (every GPU node), is refused with `measurement_mismatch`
and nothing in the node's own log says why. Run
`zs-proxy tee inspect <url> --chain` against it: the report names the register
that did not match, or says the image has no measured values yet, and prints
the registers to send us. Under `attested_passthrough` the same check applies to
the upstream gateway, so a gateway Phala moves to a new host shape fails the
upstream appraisal until a release carries its new `RTMR0`.

### `tee.mode=… requires an engine inside the CVM` at startup

You set `tee.mode` to a non-`none` value while leaving `llm.provider` pointed at
something the node cannot show is in the enclave. Three fixes, depending on what
you are running:

- **`llm.provider: local`** — configure
  [`llm.local.models`](./operator-guide.md#option-1--local-llamacpp-recommended-for-self-hosted-gpus).
  Works under every TEE mode.
- **`kronk` / `lmstudio` / `llamacpp` on a loopback `base_url`** — legal under
  `dstack-tdx`, provided the engine is a digest-pinned service in the same
  measured compose. See `deploy/dstack/docker-compose.gpu.yaml.example`.
- **`tee.dataflow: attested_passthrough`** — if you really do intend to forward
  to a named zero-retention upstream.

**`openai_passthrough` is refused even on `127.0.0.1`**, so pointing it at a
local port is not a workaround: the node cannot tell an opaque
OpenAI-compatible endpoint apart from a relay to a hosted API. Use the runtime's
own provider name instead. See [Hard rules](#hard-rules-and-validation).

### `builtin tools: this node serves egress tools under tee.mode` at startup

Not an error — a WARN, naming the egress built-in tools this node offers. It is
there because your posture and retention tier describe the inference route, and
these tools are a route out that a caller can open per request. Nothing to fix;
see [1c](#hard-rules-and-validation) for why the caller's `tools[]` is the
switch, and for the `builtin_tools` stanza that withholds them if you would
rather not offer them.

### `tee.attestation.nras_url is required for tee.mode=…`

You set `tee.mode: nvidia-cc-tdx` (or `nvidia-cc-snp`) but blanked the
NRAS URL. Set it to `https://nras.attestation.nvidia.com` or your
private attestation endpoint.

### `tee.mode=… is not supported`

You typo'd the mode or used a value the validator doesn't recognize.
The accepted set is `none`, `stub`, `dstack-tdx`, `nvidia-cc-tdx`,
`nvidia-cc-snp`. The two `nvidia-cc-*` modes pass validation but are not
implemented in this build, so the node refuses to start with either.

### Proxy reports `key_binding_mismatch`

This tag has three causes.

- **The payer holds no valid ephemeral key for this node.** Most often
  `zs.operator_id` or `zs.node_id` names another registration that shares
  this node's hot key, for example because the CVM config was copied from
  a sibling node. The proxy also logs `operator ephemeral sealing-key
  advertisement failed verification`. Fix the config and restart; see
  [Setup](#setup). An advertisement that expired in transit, such as a
  relay serving an old response, gives the same tag without that warning
  and clears on the next refresh.
- **The payer runs a release older than protocol 9.9.** It requires the
  last 32 bytes of `report_data` to be zero, and a 9.9 node fills them.
  The payer has to upgrade; nothing on the node fixes it.
- **The first 32 bytes of the quote's `report_data` differ from
  `SHA-256(ephemeral_age_pubkey || be64(operator_id))`.** An unmodified
  node does not produce this.

### Proxy reports `aux_binding_absent`

The last 32 bytes of `report_data` are zero: this node runs a release
older than protocol 9.9. Upgrade the node.

### Proxy reports `aux_binding_mismatch` or `happ_preimage_missing`

The signed binding does not match the `app_models`, `posture` or
`upstream_attestation` the proxy received. The usual cause is a version gap:
the binding's format changed in 9.10 and in 9.15, so a node and a payer on
different sides of either release refuse each other here. Upgrade whichever
side is older.

On matching versions, an unmodified release builds each of them from the value
it publishes, so it does not produce either tag by itself. Something between
the node and the payer changed the response body: a reverse proxy in front of
the node, or a relay the payer fetched through. If other payers see the node as
attested, the cause is on that payer's path.

`happ_preimage_missing` means the bundle listed no models and the signed
half is not this node's empty-catalog value. Either the list was stripped
in transit, or the catalog really is empty and the node id or nonce
differs.

### Proxy reports `happ_preimage_invalid`

`app_models` contains an entry the proxy refuses: a missing key, a null, a
duplicate or empty model id, a digest on an unverifiable entry, or a
`weights_state` it does not know. The node refuses to mint over a catalog
like that, so again look for a rewritten response body, or a payer on an
older release than a node that added a new `weights_state`.

### Proxy reports `posture_upstream_unverifiable`

The attestation verified, but the upstream your posture names is not one a
payer can hold to its claim. The posture's `upstream_base_url` must be https
with a plain host. It must then be either xAI with zero-retention
enforcement, or the posture's signed `upstream_attested` bit must be set (it
is whenever `tee.upstream_attestation` is configured) and the bundle must
carry an `upstream_attestation` block with protocol `aci/1`, `tinfoil/v3` or
`tinfoil-gateway/v1`. A current release refuses to boot unless the first holds
or `tee.upstream_attestation` is configured, so on a healthy config this tag
means **your upstream lease lapsed or was revoked**. The node publishes the
block only while its appraisal of the upstream holds, and requests fail with
403 `upstream_attestation_required` meanwhile. Check the node's logs for the
upstream appraisal failure, and see "If you configured
`tee.upstream_attestation`, your bundle carries a second appraisal" above. A
block removed in transit reports `aux_binding_mismatch` instead.

If the lease is live, report it as a node defect.

### Proxy reports `vendor_chain_invalid`

The TDX or SEV-SNP report's PCK / VCEK certificate chain didn't verify
against Intel or AMD's roots. Causes:

- Microcode out of date — patch the host.
- Vendor CRL has revoked your platform's intermediate. Patch.
- Your cloud platform's confidential-VM image is using a chain the
  proxy isn't configured to trust. Coordinate with the proxy operator.

### Proxy reports `nras_unreachable` / `vendor_eat_invalid`

The GPU EAT failed verification. Causes:

- NRAS is down or rate-limiting (rare; check
  [NVIDIA's status page](https://docs.attestation.nvidia.com/NRAS/nras_releases.html)).
- The GPU's CC mode was disabled or the firmware is older than NRAS's
  current acceptable window. Run
  `nvidia-smi conf-compute -f` and update the GPU firmware.

### Startup WARN: "dstack guest agent publishes no tcb_info.app_compose"

The node is minting evidence, serving traffic, and healthy — but its
bundle carries no `app_compose`, so a payer can confirm this CVM is
measured and cannot check **what** it runs. dstack 0.5.9 publishes the
document; an agent that does not is older than that.

- Remedy: redeploy with an explicit `--image dstack-0.6.5`.
  Letting `phala deploy` choose is also how you end up on a **dev** OS
  image — same flag, two problems.
- Consequence while it persists: **no payer counts you as attested**, so
  you receive no TEE-required traffic; requests that do not require TEE
  still route. The release match needs the document, so a bundle without
  one is refused rather than skipped.

The sibling WARN, "published a tcb_info this build cannot decode", is a
**zs-node bug rather than a deployment error** — dstack changed the
shape of that field. Report it; there is nothing to fix in your config.

### WARN: "publishing evidence without this release's signed record"

The node is healthy and serving. It has no
[release record](#the-stated-costs-of-rung-1) to publish, so a payer whose SDK
doesn't already list your release doesn't count the node as attested and sends it
no TEE-required traffic. Requests that do not require TEE still route. `err` says
why:

- **`GitHub holds no release record for this image`**: normal just after a
  release, because a maintainer approves each record after the image is
  published. A prerelease, or a build that is not a release, never has one.
- **A connection error or a timeout**: allow outbound HTTPS to the host it names,
  `api.github.com` or `tmaproduction.blob.core.windows.net`.
- **`GitHub answered 403` or `429`**: GitHub allows 60 of these requests an hour
  from one address. It clears by itself.
- **A code such as `signer_mismatch`**: payers would refuse the record too.
  Report it to the zs-node maintainers; there is nothing to fix in your config.

There is nothing to restart. The node looks again by itself and publishes the
record as soon as it has it, with a log line that says so. When GitHub didn't
answer it tries again after a minute, then less often, up to every 10 minutes.
Otherwise it tries every 10 minutes. The WARN repeats once an hour while the
problem lasts, and at once when the cause changes.

### Every mint fails: "app_compose does not hash to the compose-hash this quote measured"

The node refuses to publish and `/v1/zs/attestation` returns `503
attestation_unavailable` indefinitely. The guest agent's `/Info`
describes a different deployment than the quote it just minted, and
because dstack computes `compose_hash` **as** `sha256(app_compose)`,
the two cannot disagree on a healthy CVM. This is deliberately fatal
rather than a silent degradation: there is no reading in which the node
is fine, so it fails where you can see it instead of being quietly
demoted by every payer.

Restart the CVM first — a wedged guest agent is the likely cause. If it
survives a restart, capture `/Info` and the `/GetQuote` event log and
report it; do not work around it by pinning the hash at a payer, since
you would be asking them to trust a document the hardware did not
measure.

Note the two absences that are **not** this and do not stop a mint: a
log that replays but carries no `compose-hash` event, and an `/Info`
call that fails mid-refresh. Both log a WARN and publish evidence
without the document.

### Payers stop routing to you and you cannot see why

The symptom is silence: your node boots, mints evidence, answers
`/v1/zs/attestation`, and its logs say nothing — because the refusal
happens entirely on the payer's side, against a document you published
and rules you do not run. Nothing reaches you.

Run the payer's verifier yourself rather than guessing:

```bash
zs-proxy tee inspect https://<app-id>-9090.<gateway-domain> --chain
```

Every rule that refuses you is printed by code, with the offending
value. The common ones are their own sections below; the two that catch
people first are an env name that is not a secret (`env_not_allowed` —
the unmeasured channel is for keys only) and `root_backdoor_env`, which
means you deployed without `--no-dev-os` and shipped an SSH key that
Phala's boot script installs for root.

Read the WARN a payer's proxy logs, if you can get it — the two are
different findings and send you to different places:

- `attestation: the measured compose violates policy` — your document
  is genuinely yours and breaks a content rule. `tee inspect` names it.
- `attestation: the published compose is not the one this quote
  measured` — the hash gate. Your document does not belong to your
  quote, which is the section above, not a policy question.

### Payers stop routing to you, and their proxy logs `pre_launch_script`

Your node is fine. The compose content rules refuse an *unrecognized root boot
hook*, and the script in question is not yours — Phala's Cloud API injects
~17 KB of bash that runs as root before your container, and the verifier pins
its sha256.

**The digest is not on any release cadence you or we control.** The script is
not in the `phala` CLI at all (checked against 1.1.21); it is added server-side
at deploy time, so it changes whenever Phala edits their template, with no
version and no release note. The first deployment after such a change is
refused by every verifier carrying the old digest, while behaving perfectly.

Read your own value, and read the script it names before asking anyone to trust
it:

```bash
# jq -j on the inner extraction, NOT -r: -r appends a newline, and the digest is
# taken over the script's exact bytes. The wrong flag yields a plausible-looking
# hash that matches nothing, and the mistake surfaces only as a still-refused
# node after someone has trusted the value you reported.
curl -s https://<host>/v1/zs/attestation \
  | jq -r .app_compose | jq -j .pre_launch_script | sha256sum
# and to actually read it:
curl -s https://<host>/v1/zs/attestation | jq -r .app_compose | jq -r .pre_launch_script
```

If you have `zs-proxy` to hand, `zs-proxy tee inspect https://<host>` prints the
same byte count and digest under a `pre_launch_script` heading. It computes them
in Go rather than through a shell pipeline, so it cannot be got wrong the way
above — prefer it, and use the pipeline when you have only `curl` and `jq`.

Then either open an issue so the digest ships in the next release, or ask the
payer's proxy operator to add it to `zs.tee.trusted_pre_launch_digests`, which
replaces the built-in list. A browser client has no such setting — it needs a
new bundle — so this is worth reporting rather than working around one proxy at
a time.

### Payers stop routing to you, and their proxy logs `init_script`

dstack 0.6 has a second root boot hook, `init_script`, which runs before the
pre-launch script and before Docker. Payers pin its sha256 the same way, and an
unrecognized one is refused. There are two ways to have one:

- **Phala added it.** Since 2026-12-22 its Cloud API adds a script to a CVM it
  deploys or updates, whether or not you asked for one. It checks that the
  `user_config` file the host supplies is signed by Phala for your app, and
  replaces the file with `{}` if not. A payer trusts it once its proxy or client
  is on a release that lists it.
- **You turned one on.** `phala deploy --init-script` and `phala cvms
  init-scripts` select Phala's named scripts, such as `docker_cleanup`. Payers
  list none of those, so turn it off.

Every redeploy or update can add or change the script, so while a node is
serving payers, check that they accept the current one before you update it.

Read what your node runs:

```bash
curl -s https://<host>/v1/zs/attestation | jq -r .app_compose > app-compose.json
# how many scripts there are; 0 means this is not your problem:
jq '.init_script | length' app-compose.json
# the first one's sha256 ([1] for the second). As above, jq -j and not -r:
jq -j '.init_script[0]' app-compose.json | sha256sum
# and to read them:
jq -r '.init_script[]' app-compose.json
```

`31bdb7e71f97cdfdbb9360976dfc7bc30edfb4cce58cbfe43e9481db6a5dd605` is the
`user_config` check. For any other value that you did not turn on yourself, open
an issue so the script can be read and its digest shipped. There is no payer
setting that accepts one.

### `503 stale_attestation` on `/v1/zs/attestation`

The node's evidence is older than `2 × refresh_interval`. Either the
refresh loop is failing (check node logs for the underlying error from
nvtrust or NRAS) or NRAS has been unreachable for the whole stale
window. Manual remedy: restart the node to force a fresh mint.

### "Out of CC bounce-buffer memory" or sudden GPU OOM after enabling CC

GPU CC mode allocates a per-boot bounce buffer for PCIe DMA. The
default size is GB-scale and reduces effective HBM available to your
model. Lower one of:

- `llm.local.models[].context_window`
- `llm.local.parallel_slots`
- `gpu_layers` (offload some layers to CPU)

Or move to a larger VRAM SKU (H200 over H100, B200 over B100). The
exact bounce-buffer size depends on driver version; refer to NVIDIA's
CC deployment guide.

## Reference

### TEE-related documents

- [`TEE.md`](https://github.com/TxnLab/zerosignal/blob/main/TEE.md) — protocol-level threat
  model, encryption walk, key-binding rationale.
- [`SPEC.md`](https://github.com/TxnLab/zerosignal/blob/main/SPEC.md) §3e — wire-spec section
  on optional node hardware attestation (cross-references the protocol
  doc above).

### Sources and further reading

NVIDIA hardware and attestation:

- [NVIDIA H100 Confidential Computing tech blog](https://developer.nvidia.com/blog/confidential-computing-on-h100-gpus-for-secure-and-trustworthy-ai/)
- [NVIDIA Secure AI with Blackwell and Hopper whitepaper (Aug 2025)](https://docs.nvidia.com/nvidia-secure-ai-with-blackwell-and-hopper-gpus-whitepaper.pdf)
- [NVIDIA CC Deployment Guide TDX (April 2026)](https://docs.nvidia.com/cc-deployment-guide-tdx.pdf)
- [NVIDIA Remote Attestation Service (NRAS) docs](https://docs.attestation.nvidia.com/NRAS/nras_releases.html)
- [nvtrust SDK on GitHub](https://github.com/NVIDIA/nvtrust)

CPU TEE platforms:

- [Intel TDX architecture spec](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-trust-domain-extensions.html)
- [AMD SEV-SNP whitepaper](https://www.amd.com/system/files/TechDocs/SEV-SNP-strengthening-vm-isolation-with-integrity-protection-and-more.pdf)

Cloud / runtime platforms:

- [Phala Cloud GPU TEE](https://phala.com/gpu-tee)
- [Phala `private-ml-sdk`](https://github.com/Phala-Network/private-ml-sdk)
- [dstack confidential-AI docs](https://github.com/Dstack-TEE/dstack/blob/master/docs/confidential-ai.md)
- [Azure Confidential VM with NVIDIA H100 GPUs](https://learn.microsoft.com/en-us/azure/confidential-computing/confidential-vm-overview)

Research:

- ["Confidential Prompting" (arxiv 2409.19134)](https://arxiv.org/abs/2409.19134)
- [GPU TEE benchmark study (arxiv 2409.03992)](https://arxiv.org/abs/2409.03992)
- [Spheron 2026 deployment guide](https://www.spheron.network/blog/confidential-gpu-computing-nvidia-tee-encrypted-vram/)

### Related operator docs

- [`./operator-guide.md`](./operator-guide.md) — main operator guide
  (everything not TEE-specific lives there).
- [`../DEVELOPMENT.md`](../DEVELOPMENT.md) — node architecture and HTTP surface.
- [`../config.example.yaml`](../config.example.yaml) — annotated config
  template (includes the `tee:` block).
- [`../internal/llm/LOCAL_PROVIDER.md`](../internal/llm/LOCAL_PROVIDER.md)
  — llama.cpp supervisor concurrency and slice rollout status.
