# ZeroSignal node operator guide

End-to-end walkthrough for running a ZeroSignal node in production. This is the
canonical operator-facing reference: register on-chain → install → configure →
run → monitor → rotate keys.

If you're a developer working on the node code, you want
[`../DEVELOPMENT.md`](../DEVELOPMENT.md) (architecture) and
[`../AGENTS.md`](../AGENTS.md) (conventions) instead. This document only
changes when operator-visible behavior changes.

## Table of contents

1. [What you're running](#what-youre-running)
2. [Prerequisites](#prerequisites)
3. [Day 0 — register your operator on-chain](#day-0--register-your-operator-on-chain)
4. [Install](#install)
5. [Encryption keys (nothing to manage)](#encryption-keys-nothing-to-manage)
6. [Keystore (signing mnemonic)](#keystore-signing-mnemonic)
7. [LLM engine setup](#llm-engine-setup)
8. [Image generation](#image-generation)
9. [Configuration](#configuration) — including [`zs-node init`](#quick-start-zs-node-init)
10. [Algorand wiring](#algorand-wiring)
11. [Run the node](#run-the-node)
12. [Verify the install](#verify-the-install)
13. [Diagnose with `zs-node doctor`](#diagnose-with-zs-node-doctor)
14. [Monitoring](#monitoring)
15. [Day 2 — operations](#day-2--operations)
16. [Troubleshooting](#troubleshooting)
17. [Reference](#reference)

---

## What you're running

The ZeroSignal node is a small Go daemon that:

- accepts encrypted (sealed envelope) chat-completion / responses requests
  admitted via a reserve-issued ticket — non-envelope POSTs are rejected,
- forwards the decrypted prompt to your chosen upstream LLM (OpenAI-compatible
  HTTP, a supervised local llama.cpp, or Google Vertex AI),
- seals the response back to the client,
- drives the operator side of on-chain settlement against the ZeroSignalEscrow
  contract.

You provide the inference compute and an Algorand-funded operator account.
ZeroSignal's proxy fronts clients and routes requests to your node based on the
operator id you register on-chain.

```
client → proxy → YOUR NODE → upstream LLM
                    ↓
              Algorand (escrow + settlement)
```

### Privacy invariant: prompts and responses are never retained

ZeroSignal makes a hard privacy promise to payers about **your node** and
**the proxy in front of it**: the content of a payer's prompts and the
LLM's responses must not be retained anywhere along the request path
that you control. Upstream retention (at the LLM provider) is
*caller-controlled* with a privacy-preserving default. Two layers cover
the picture:

**1. Upstream retention defaults to off; the caller may opt in.**
The proxy and your node both inject `store: false` on every admitted
request that did not explicitly set the field, so an unsophisticated
client (curl, a quick script) does not silently inherit the upstream
provider's retention default. A client that needs server-side retention
features — most prominently Responses API `previous_response_id`
continuation, which is mutually exclusive with `store: false` on strict
providers — may opt in by sending `store: true` explicitly. That value
is preserved end-to-end. The practical consequences:

- If you front ZeroSignal traffic with an **OpenAI** API key, OpenAI's
  storage/dashboard for that key will contain only those ZeroSignal
  requests where the *caller* explicitly opted into retention.
  Requests with no explicit `store` and requests with `store: false`
  are not stored upstream.

**If you need unconditional upstream non-retention** — for compliance
reasons, contractual commitments to your payers, or jurisdictional
constraints that the protocol's caller-controlled default does not
satisfy — you can restore the older "always rewrite to false"
behavior at your edge. Wrap the request body with a small middleware
that overwrites `store` to `false` regardless of what the caller
sent, applied before sealing on the proxy and/or before the upstream
forward on the node. The `inject.DefaultStoreFalse` building block in
`github.com/TxnLab/zerosignal/go/inject` is the natural starting point — replace its
"preserve when present" branch with an unconditional set. Be aware
this also disables Responses API `previous_response_id` continuation
for your clients (the two are mutually exclusive on strict
providers), and announce that to your payers so they can plan around
it.

**2. Node-side non-retention is your responsibility.**
The reference node implementation deliberately does not log decrypted
prompts or response bodies — only token counts, ticket / operator
metadata, and error reasons. As an operator you MUST preserve that
property:

- **Do not** wrap the node with reverse proxies, middlewares, or sidecars
  that capture request or response bodies (e.g. nginx `$request_body`
  / `proxy_pass` body capture, Envoy access-log body fields, mitmproxy,
  any "log everything" debug shim).
- **Do not** persist decrypted prompts, completions, tool-call arguments,
  or tool-call outputs to disk, a database, an observability platform,
  or any third-party service.
- **Do not** add log statements that include prompt or response content
  to local patches of the node. If you need to debug a specific request
  in development, do it in development with synthetic prompts — never
  on a production node serving real payers. For the common case of
  "what did my OpenAI-compatible upstream reject?", the node ships a
  built-in, off-by-default `llm.openai.debug_dump_errors` switch (see
  [OpenAI-compatible passthrough](#option-2--openai-compatible-passthrough))
  that prints the request it sent plus the
  upstream's error response to **stderr** on any non-2xx — use that
  fenced switch in development instead of hand-patching log lines. It
  writes decrypted content to stderr by design, so it is a hard startup
  error under confidential mode (`tee.mode != none`) and must stay off in
  production.
- Token counts, ticket IDs, model names, operator IDs, and timing / cost
  numbers are fine to log — they are required for settlement and
  observability and do not leak prompt content. The payer's Algorand
  address, however, is a stable pseudonym: the reference node keeps it out
  of its logs, and you should too. Use the ticket ID as your correlation
  key — it joins to the on-chain ticket box for any dispute.

Operating a ZeroSignal node while logging payer prompts or responses
violates the network's promise to its users. If you cannot meet the
non-retention requirement (regulatory obligation, internal audit
mandate, etc.), you MUST NOT run a node, and if discovered, you
will be slashed/evicted from the network.

Reference: [SPEC.md "Prompt and response non-retention"](https://github.com/TxnLab/zerosignal/blob/main/SPEC.md).

### Confidential mode (optional, hardware-attested)

The non-retention rules above are a **policy** that operators commit to.
If you want a *cryptographic* guarantee — sealed to hardware the
operator literally cannot read, with the proxy verifying attestation
evidence before sending any plaintext — ZeroSignal supports an opt-in
**confidential mode** for nodes running inside an Intel TDX or AMD
SEV-SNP CVM with NVIDIA H100/H200/Blackwell GPU Confidential Computing
enabled.

This is a self-contained deploy path with its own hardware
requirements, configuration block, deployment recipes, and
troubleshooting. It is documented separately so this guide stays
manageable. See [`./tee.md`](./tee.md) for the full reference, and
[`TEE.md`](https://github.com/TxnLab/zerosignal/blob/main/TEE.md) for the protocol-level
threat model and encryption walk. On Phala, `zs-node init --tee dstack-tdx`
writes the config and `zs-node tee compose --config` puts it in the measured
compose.

If you are not running on confidential hardware, ignore this section —
the rest of this guide covers the standard install path.

## Prerequisites

### Hardware

The node does not run models. Size the node process and the inference backend
separately. What decides the second bill is **where the backend runs**, not which
provider you name.

| Deployment | Config | This host needs |
|---|---|---|
| Backend elsewhere (hosted gateway, OpenAI, Vertex) | `openai_passthrough` with a remote `base_url`, or `vertexai` | No GPU. 1–2 vCPU, 2 GB RAM. |
| Backend on this box (vLLM, SGLang, Ollama) | `openai_passthrough` with a **local** `base_url` | The node's 2 GB plus the backend's weights + KV cache (below). |
| Backend on this box, node-supervised | `local` (llama.cpp), or `llamacpp` / `lmstudio` / `kronk` at a sibling process | Same, plus the node derives the backend's concurrency flags. |
| Image generation | `image_llm.provider: comfyui` | Its own VRAM, on top of any text model. |
| Relay-only | `zs.relay_only: true` | 1 vCPU, 256 MB. No models, tools, or settlement. |

**`openai_passthrough` appears on both sides of that table, and it is the most
common way to run your own GPU.** vLLM and SGLang speak the OpenAI API, so a node
in front of your own vLLM is `openai_passthrough` with
`base_url: http://127.0.0.1:8000/v1` — *not* `provider: local`, which means
specifically "node-supervised llama.cpp". The provider name tells you nothing
about whether you need a GPU; the `base_url` does.

Only `local` is a child process the node supervises. `lmstudio`, `llamacpp`,
`kronk`, a same-box vLLM, and ComfyUI are separate processes with their own
memory, which the node's limits and `GOMEMLIMIT` do not restrain.

The node process itself idles in the low hundreds of MB but is **not flat** —
`web_read` conversion peaks at roughly 20–70x the page size, so a memory-capped
deployment needs `GOMEMLIMIT` and the sizing table in the built-in tools section
below. Do not size a container from an idle RSS reading.

#### Backend VRAM: weights plus KV cache

```
VRAM        ~= weights + KV cache
weights     ~= params x bytes-per-param for the FORMAT (total params, not active —
               every expert stays resident)
KV/token     = 2 x layers x kv_heads x head_dim x bytes_per_element
KV total     = context_window x parallel_slots x KV/token
```

The format is usually in the model name (`-nvfp4`, `-fp8-dynamic`, `-Q4_K_M`) and
changes the weights by up to 4x:

| Format | ~GB per 1B params | Runtime | GPU floor |
|---|---|---|---|
| BF16 / FP16 | 2.0 | anything | any |
| FP8 / fp8-dynamic | 1.0 | vLLM, SGLang | Hopper or newer (H100/H200/Blackwell) |
| NVFP4 | ~0.6 | vLLM | Blackwell (B100/B200, RTX 50-series) |
| MXFP4 | ~0.6 | vLLM, llama.cpp | wider than NVFP4 |
| GGUF Q4_K_M | ~0.6 | llama.cpp, LM Studio, Ollama | any |

**FP8 and NVFP4 have a hardware floor.** The A100 has no FP8 tensor cores — vLLM
either refuses `--dtype fp8` or silently falls back to FP16, doubling the memory
you budgeted. NVFP4 needs Blackwell.

`parallel_slots: 0` resolves to `zs.max_active_tickets`, so raising ticket
concurrency multiplies the VRAM requirement. KV computed from each model's
published `config.json` at f16, shown at `context_window: 32768` with 4 slots;
`small` marks sliding-window or compressed attention, where the cache is far
cheaper than the parameter count suggests:

| Model | Params | Format | Weights | KV/token | KV @ 32k x 4 | Total | Realistic card |
|---|---|---|---|---|---|---|---|
| Gemma 4 E4B | 4.5B eff. | Q4_K_M | ~3 GB | small (SWA) | ~1 GB | ~4 GB | 8 GB, or CPU |
| Gemma 4 12B | 12B | Q4_K_M | ~7.5 GB | small (SWA) | ~2 GB | ~10 GB | 16 GB |
| Gemma 4 26B-A4B | 26B MoE (3.8B act.) | NVFP4 | ~16 GB | small (SWA) | ~2 GB | ~18 GB | 24 GB Blackwell |
| Qwen3 14B | 14B | Q4_K_M | ~8.3 GB | 160 KB | 21 GB | ~29 GB | 32 GB / 2x 24 GB |
| Qwen3 30B-A3B | 30B MoE (3B act.) | Q4_K_M | ~17 GB | 96 KB | ~13 GB | ~30 GB | 32 GB / 2x 24 GB |
| MedGemma 27B | 27B | FP8 | ~27 GB | small (SWA) | ~2 GB | ~29 GB | 40 GB Hopper+ |
| Qwen3 32B | 32B | Q4_K_M | ~19 GB | 256 KB | 34 GB | ~53 GB | 2x 48 GB |
| gpt-oss-120b | 120B MoE (5B act.) | MXFP4 | ~61 GB | ~36 KB | ~5 GB | ~66 GB | 1x 80 GB (H100) |
| DeepSeek V4 Flash | 284B MoE (13B act.) | FP8 | ~284 GB | small (compressed) | — | ~290 GB | 4x 80 GB |
| Kimi K3 | 2.8T MoE | MXFP4 | ~1.5 TB | — | — | — | multi-node cluster |

Parameter count does not predict what fits: `gpt-oss-120b` has ~4x the parameters
of Qwen3 32B and one seventh its KV cost per token, because half its 36 layers
are sliding-window and its head_dim is 64 against Qwen3's 128. Nor does the
parameter count alone tell you the weights — Gemma 4 26B-A4B at NVFP4 is a 24 GB
card, while MedGemma 27B at FP8 needs 40 GB and a Hopper-class GPU. KV cache
routinely exceeds the weights.

Image generation is a separate provider (`image_llm.provider: comfyui`) in a
separate process, with its own VRAM that adds to any text model on the same box.
There is no KV cache — the cost is transformer + VAE + text encoder +
activations, near-constant per model rather than scaling with concurrency. SDXL
needs 8+ GB, Z-Image Turbo (6B) 14–16 GB at BF16 or ~8 GB at FP8, flux-schnell
16+ GB. See the ComfyUI section below.

If it does not fit, in order of what you give up: lower `context_window`; lower
`zs.max_active_tickets` (or pin `llm.local.parallel_slots`); quantize the KV
cache with `extra_args: ["--cache-type-k", "q8_0", "--cache-type-v", "q8_0"]`
(the node derives `-c` / `--parallel` / `--cont-batching` and rejects those in
`extra_args`, but cache-type is yours); lower `gpu_layers` to spill to CPU;
then a smaller quantization or model.

**Nothing validates this.** The node reads no GGUF metadata and never inspects
VRAM — `gpu_layers` is passed to `llama-server` verbatim. The only guard is a
4M-token sanity ceiling on `context_window x parallel_slots`, expressed in tokens,
so it cannot distinguish a 24 GB card from a 192 GB one. The failure mode is at
startup in the backend: `llama-server` fails to allocate, the supervisor restarts
it five times in sixty seconds, then gives up permanently.

Multi-GPU does not require NVLink — llama.cpp splits by layer, and layer-split is
usually faster than row-split on non-NVLink pairs. On Apple Silicon the same
arithmetic applies to unified memory shared with the OS.

### Software

- **Linux (recommended for production):** Ubuntu 22.04+ or any modern x86_64
  distro. Kernel-side: `modernc.org/sqlite` is pure-Go, no libsqlite needed.
- **Windows:** supported via the prebuilt CUDA llama.cpp binary. Run the
  ZeroSignal node binary natively on Windows (or in WSL2; both work).
- **macOS:** supported as a dev environment (Metal). Not recommended for
  production due to lower concurrent throughput.
- **Go 1.27+** if building from source.
- **NVIDIA driver ≥ 535** (CUDA 12.x runtime) on GPU hosts.

### Network

- Outbound HTTPS to algod (your Algorand provider — Nodely, AlgoNode, or
  self-hosted), CoinGecko (for ALGO/USD pricing), and your upstream LLM if
  using passthrough or Vertex AI.
- Inbound HTTPS from clients and relays. The node is meant to face the internet
  directly: bind `server.listen` to all interfaces (`:9090` — dual-stack
  IPv4+IPv6; `0.0.0.0` would be IPv4-only) and
  serve HTTPS with the node's own ACME (`tls.mode: acme`), or terminate TLS at a
  **single** reverse proxy in front of it.

> **Never put a node behind a load balancer.** A node id is one process with one
> signing key and per-process admission/settlement state — two instances of the
> same node id double-admit tickets and race settlement, corrupting accounting.
> To scale, register **more nodes** (each its own node id, key, and URL) under
> your operator; clients load-balance across them automatically. A single TLS
> reverse proxy for one node is fine — a request-distributing load balancer is
> not.

### Algorand

- Two accounts:
  - **Owner account** (cold) — receives funds, owns the on-chain operator
    record. The wallet you connect in the UI to register.
  - **Signing account** (hot) — its private key lives on the node and signs
    tickets/receipts. Generate fresh; do not reuse a wallet you care about.
- Some ALGO in the owner account to cover the operator-box MBR (~0.1 ALGO)
  and a small reserve for settlement transaction fees.
- A funded **signing account** to pay for the per-request ALGO fees on
  `open()` and `settle()` (the operator pays the entire group's fees via
  Algorand fee pooling so the payer's net ALGO cost is zero — see
  [Settlement watchdog § Operator ALGO float](#operator-algo-float)).
  Top up occasionally — the node does not auto-fund.
- An algod endpoint that **observes the mempool** — admission verifies the
  payer's escrow `open()` via `algod.PendingTransactionInformation` before
  the txn confirms, so the algod must see incoming pending transactions. A
  public RPC like Nodely / AlgoNode satisfies this out of the box. A
  self-hosted algod must either be **participating in consensus** or have
  **`ForceFetchTransactions: true`** in its `config.json`. See
  [Algorand wiring § Algod must observe the mempool](#algod-must-observe-the-mempool)
  below for details. (Tests that set `escrow_app_id: 0` skip this
  requirement, but that mode isn't usable in production — see
  [ZeroSignalEscrow app id](#zerosignalescrow-app-id) below.)
- **Privacy note — your algod provider learns payer addresses.** Admission
  probes the payer's account before serving: a funds-gate
  `AccountInformation(payer)` (escrow opt-in check) and, on the free tier, a
  `freeTicketAllowance(payer)` simulate. An agent on a spending grant is
  looked up by its own address instead. Each of these carries the payer's
  address to whatever algod you point at, so a third-party public RPC sees
  which payer is reserving on your node — a stable pseudonym, though never
  the prompt. There is no protocol-level fix today (dropping the gates would
  remove admission defenses). If withholding that from a third party matters
  to you or your payers, **run your own algod** rather than a shared RPC. A
  future protocol change (pool-keyed admission) will remove this leak
  structurally.

## Day 0 — register your operator on-chain

Before installing the node, register on-chain so you have an `operator_id` and a `node_id`.
Use the operator dashboard at <https://operator.zerosignal.ai/> — it's the
supported path, and the only one. There's no CLI subcommand and no sign-up form:
you connect your owner wallet and sign.

1. Generate the **signing account** (hot key the node will use):

   ```bash
   # Use any Algorand wallet generator. Examples:
   #   algokit goal account new
   #   pera/lute (export the 25-word mnemonic)
   ```

   Save the 25-word mnemonic — you'll set it as an env var on the node host.
   Save the address — you'll register it on-chain in the next step.

   On Solana, `solana-keygen new -o node.json` makes the key; the node loads
   the file itself (`ZS_MNEMONIC_URLS=signing=file:///path/to/node.json`), not
   the phrase `solana-keygen` printed, which derives a different address.

2. **No encryption key to generate.** Request encryption uses a short-lived
   in-memory ephemeral key the node manages itself (mandatory forward secrecy)
   — there is nothing to create, copy, or register on chain. See
   [Encryption keys](#encryption-keys-nothing-to-manage).

3. Open <https://operator.zerosignal.ai/>, switch to your target network,
   connect your **owner account** wallet, and use the "Register Operator"
   form. The only optional input is a name your wallet holds: an NFD on
   Algorand, a .sol name on Solana. The dashboard checks you own it.

   The wallet signs the registration, which funds the operator record's
   storage **and escrows the operator stake** ($250 in USDC by default — see
   "Operator stake escrow" below) from your owner account. The dashboard
   shows the new `operator_id` — note it down. You'll set this in the node
   config.

4. On the operator's detail page, add a node. You'll need:

   - Signing address (from step 1). On Algorand the form defaults it to your
     connected wallet; replace it with the hot key's address.
   - Base URL — your node's public HTTPS endpoint (e.g.
     `https://node.example.com`); payers use this to reach you. Max 248
     bytes.

   The wallet signs the node's registration. The first node is covered by the
   operator stake; each additional node escrows $25 more in USDC. Note the
   `node_id`.

5. Check the node on the operator's page: it should show the right signing
   address and base URL.

`zs-node init` (see [Quick start](#quick-start-zs-node-init)) asks for both
ids and checks the records on chain.

On Algorand, if you'd rather drive `createOperator` from a script, the ABI signature is
`createOperator(pay, axfer, uint64) -> uint64` — the `pay` funds the box MBR
and the `axfer` escrows `requiredOperatorStakeUsdc()` micro-USDC (USDC is
6-decimal, so the dollar amount maps 1:1 — no oracle conversion; see
`contracts/algorand/contracts/ZeroSignalEscrow.algo.ts`). The dashboard's
`RegisterOperatorForm` is the working reference.

## Install

Most operators install a signed release build (Option A); the Docker and
from-source paths follow.

### Option A — Release build (recommended)

Prebuilt, signed `zs-node` binaries are published to the public
[`txnlab/zs-node`](https://github.com/txnlab/zs-node) repo:

```bash
# Linux / macOS — one-line installer
curl -fsSL https://zerosignal.ai/install.sh | sh -s -- zs-node

# macOS via Homebrew — signed, notarized universal binary
brew install txnlab/tap/zs-node

# Windows
scoop bucket add txnlab https://github.com/txnlab/scoop-bucket
scoop install zs-node

# manual — download, verify against checksums.txt, put on PATH
#   https://github.com/txnlab/zs-node/releases/latest
#   zs-node_<version>_linux_<arch>.tar.gz
```

The installer detects your OS and architecture, verifies the download's SHA-256
against the release's own `checksums.txt`, and installs to `/usr/local/bin` if
you can write there or `~/.local/bin` otherwise. It never uses `sudo` and never
starts anything. Read it first if you'd rather:
`curl -fsSL https://zerosignal.ai/install.sh | less`. Pin a version with
`ZS_VERSION=X.Y.Z`, or choose the directory with `ZS_INSTALL_DIR`. Re-run it to
upgrade — it reinstalls into the same directory, which matters because the
service unit records the binary's path.

Then continue to [Run the node](#run-the-node) to install the service unit.

### Option B — Docker

Pull the prebuilt multi-arch image (linux/amd64 + arm64):

```bash
docker pull ghcr.io/txnlab/zs-node:latest
```

Or build the static `scratch`-based image yourself from `node/Dockerfile`
(source access required):

```bash
# from repo root
docker build -t zs-node:local -f node/Dockerfile node
```

Run it with your config and secrets:

```bash
docker run -d \
  --name zs-node \
  --restart unless-stopped \
  --stop-timeout 400 \
  -p 9090:9090 \
  -p 127.0.0.1:9091:9091 \
  -e NODE_SERVER_LISTEN=:9090 \
  -e NODE_SERVER_PRIVATE_LISTEN=:9091 \
  -e NODE_LLM_OPENAI_API_KEY=sk-... \
  -e OPERATOR_SIGNING_MNEMONIC="word1 word2 ... word25" \
  -v /etc/zerosignal/config.yaml:/app/config.yaml:ro \
  -v zs-node-data:/app/data \
  zs-node:local --config /app/config.yaml
```

> `server.listen` defaults to loopback (`127.0.0.1:9090`). A serving node — in a
> container or on a host — must bind all interfaces: set
> `NODE_SERVER_LISTEN=:9090` (dual-stack IPv4+IPv6). The private listener
> (`server.private_listen`, `/healthz` + `/livez` + `/metrics`) stays on `127.0.0.1:9091` —
> keep it loopback / a private network.
>
> The same applies to `NODE_SERVER_PRIVATE_LISTEN` (default `127.0.0.1:9091`,
> serving `/healthz`, `/livez` and `/metrics`). Set it to `:9091` (all interfaces) if
> your probes / scrape live in another container, and bind-mount the host
> port with `-p 127.0.0.1:9091:9091` so the private listener doesn't escape
> the host. Set it to the empty string to colocate ops routes on the public
> port. In YAML / compose, quote the value as `":9091"` because the leading
> colon is otherwise a mapping marker.

### Option C — Build from source

Requires Go 1.27+. The source is public at
[`github.com/TxnLab/zs-node`](https://github.com/TxnLab/zs-node), as is the
protocol module it imports (`github.com/TxnLab/zerosignal/go`). Most operators
should prefer Option A.

```bash
git clone https://github.com/TxnLab/zs-node
cd zs-node
go build -trimpath -ldflags "-s -w" -o zs-node .
sudo install -m 755 zs-node /usr/local/bin/zs-node
```

For a hardened service unit, see [Run the node](#run-the-node).

### Option D — Build inside Docker for a custom image

Use the multi-stage `Dockerfile` as a base:

```bash
docker buildx build -t zs-node .
```

## Encryption keys (nothing to manage)

The node holds **no** long-lived encryption key. ([age](https://age-encryption.org)
is the encryption format used throughout: an ephemeral X25519 key agreement
establishes a shared secret, then ChaCha20-Poly1305 authenticates and encrypts
the payload — an "age recipient" is just the public half of one of these keys.)
Request envelopes are sealed to a short-lived **ephemeral** age recipient the
node generates in memory, rotates
on a fixed cadence (~20 min), signs under your on-chain signing key, and
advertises on `/v1/zs/details` — then erases on rotation and on restart. That
in-memory-only erasure *is* the forward-secrecy guarantee: a later compromise of
the host's on-disk secrets cannot decrypt traffic that was sealed to an
already-erased key. So there is deliberately nothing to generate, configure,
mount, back up, or rotate by hand:

- No `age-keygen` / `node.key` file, and no `zs.identity_path` config.
- The register-node form takes only the signing address and base URL — there is
  no encryption public key to publish on chain.
- Forward secrecy is **unconditional**: sealing parties (proxy / client) refuse
  an operator that advertises no fresh, signed, in-policy ephemeral rather than
  downgrade, and a node whose key rotation has chronically failed simply returns
  503 on `/v1/zs/details` and `/v1/zs/reserve` until it recovers.

The only node secret you provision is the Ed25519 **signing** mnemonic — see
[Keystore](#keystore-signing-mnemonic) below.

## Keystore (signing mnemonic)

The signing account's 25-word mnemonic must reach the node at startup. The
node refuses to start if the mnemonic for `zs.signing_addr`
isn't loaded.

Two supported sources:

### Env var (simplest)

Any env var ending in `_MNEMONIC` is picked up. The label before the suffix
is informational; lookup is by derived address.

```bash
export OPERATOR_SIGNING_MNEMONIC="word1 word2 word3 ... word25"
```

For systemd, put this in `/etc/zerosignal/secrets.env` (mode `0600`, owned by the
service user) and reference it from the unit's `EnvironmentFile=`.

### Cloud secret manager (recommended for production)

Set `ZS_MNEMONIC_URLS` to a comma-separated list of `name=url` pairs:

```bash
export ZS_MNEMONIC_URLS="signing=awssecretsmanager://arn:aws:secretsmanager:us-east-1:123456789012:secret:zerosignal/operator-signing-AbCdEf"
```

Supported schemes: `awssecretsmanager://`, `awsparamstore://`,
`gcpsecretmanager://`, `azurekeyvault://`, `file://`. Each backend uses its
standard credential discovery (IAM role, ADC, managed identity).

A `literal:` entry is the key itself rather than a place to fetch it from, so
one variable can hold several keys:
`ZS_MNEMONIC_URLS="algo=literal:word1 … word25,sol=literal:word1 … word12"`.
Use it where the host passes the node a fixed set of variables, as a TEE
deployment does (see "Serving both rails"); elsewhere separate `*_MNEMONIC`
variables are plainer. A `solana-keygen` keypair file's JSON array can't be a
literal, because its commas separate entries: use the key's base58 form.

Full reference: [the keystore README](https://github.com/TxnLab/zerosignal/blob/main/go/keystore/README.md).

## LLM engine setup

Pick the upstream that fits your hardware and operational preference. You
declare the choice via `llm.provider` in `config.yaml` (one of
`openai_passthrough`, `local`, `vertexai`).

### Option 1 — Local llama.cpp (recommended for self-hosted GPUs)

The node supervises a `llama-server` child process on loopback. You install
`llama-server` once; the node starts/restarts it automatically.

#### Linux + NVIDIA CUDA (Ubuntu 22.04 / 24.04)

```bash
# 1. Driver — aim for >= 535 (CUDA 12.x runtime).
sudo apt install -y nvidia-driver-550
sudo reboot
nvidia-smi      # confirm GPU(s) visible

# 2. Prebuilt llama.cpp CUDA binary. Pin to a known-good tag.
LLAMA_TAG=b4500     # replace with the tag your team has smoke-tested
curl -L -o llama.zip \
  https://github.com/ggerganov/llama.cpp/releases/download/${LLAMA_TAG}/llama-${LLAMA_TAG}-bin-ubuntu-cuda-x64.zip
unzip llama.zip -d /tmp/llama
sudo install -m 755 /tmp/llama/build/bin/llama-server /usr/local/bin/llama-server
sudo cp /tmp/llama/build/bin/lib*.so /usr/local/lib/
sudo ldconfig
llama-server --version

# 3. Pull a GGUF that fits weights AND KV cache -- see "Backend VRAM" above.
#    Budget ~0.6 GB per billion params for weights, then add
#    context_window x parallel_slots x KV-bytes-per-token on top.
mkdir -p /srv/models
huggingface-cli download bartowski/Qwen_Qwen3-14B-GGUF \
  Qwen3-14B-Q4_K_M.gguf --local-dir /srv/models
```

Config snippet:

```yaml
llm:
  provider: "local"
  local:
    binary_path: "/usr/local/bin/llama-server"   # default
    parallel_slots: 0                            # 0 = derive from max_active_tickets
    models:
      - id: "qwen3-14b"
        model_path: "/srv/models/Qwen3-14B-Q4_K_M.gguf"
        context_window: 16384                    # x parallel_slots = KV budget
        gpu_layers: 99                           # offload all layers
        # Dual-GPU: extra_args: ["--split-mode", "row", "--tensor-split", "1,1"]
        # Tight on VRAM: add "--cache-type-k", "q8_0", "--cache-type-v", "q8_0"
```

At `context_window: 16384` this model costs ~2.6 GB of KV cache per slot on top of
~8.3 GB of weights, so the resolved `parallel_slots` (i.e. `zs.max_active_tickets`)
is what decides whether it fits. Check that before starting it — nothing in the
node will.

#### Windows + NVIDIA CUDA (Windows 11 / Server 2022)

```powershell
# 1. NVIDIA Studio or Game Ready driver (latest). The CUDA toolkit is NOT
#    required at runtime — the prebuilt binary ships the CUDA runtime libs.

# 2. Download and extract the Windows CUDA build.
$tag = "b4500"
$url = "https://github.com/ggerganov/llama.cpp/releases/download/$tag/llama-$tag-bin-win-cuda-x64.zip"
Invoke-WebRequest -Uri $url -OutFile "$env:TEMP\llama.zip"
Expand-Archive "$env:TEMP\llama.zip" -DestinationPath "C:\llama"

# 3. GGUF model (use huggingface-cli or direct download).
mkdir C:\models
```

Config (use forward slashes or escaped backslashes):

```yaml
llm:
  provider: "local"
  local:
    binary_path: "C:/llama/llama-server.exe"
    models:
      - id: "qwen-2.5-14b"
        model_path: "C:/models/Qwen2.5-14B-Instruct-Q4_K_M.gguf"
        context_window: 16384
        gpu_layers: 99
```

#### macOS + Metal (dev / small models)

```bash
brew install llama.cpp
```

```yaml
llm:
  provider: "local"
  local:
    binary_path: "/opt/homebrew/bin/llama-server"
    models:
      - id: "qwen-2.5-0.5b"
        model_path: "/Users/you/models/qwen2.5-0.5b-instruct-q4_k_m.gguf"
        context_window: 32768
        gpu_layers: 99
```

#### Capacity-planning rule of thumb

The supervisor sizes llama-server's KV cache as
`context_window × parallel_slots`. With `parallel_slots: 0`, it auto-derives
from `zs.max_active_tickets` — so raising admission capacity also raises
VRAM use. A config that runs at 4 slots may not fit at 16.

Watch the `llama-server slot config` log line on startup: it prints
`parallel_slots`, `ctx_per_session`, `total_kv_ctx`, `cont_batching`. Use
that as your source of truth.

For dual-GPU specifics and the slice-by-slice rollout status, see
[`../internal/llm/LOCAL_PROVIDER.md`](../internal/llm/LOCAL_PROVIDER.md).

#### Serving multiple local models

The `local` provider in this option supervises **one** `llama-server`
child per node, by design. If you need more than one local model on a
host, you have two paths:

**Path A — passthrough to a multi-model engine (recommended for >1
local model on one host).** LMStudio, Ollama, vLLM, and TGI all serve
multiple models from a single OpenAI-compatible HTTP endpoint and
handle model selection (load/unload, swap policy) themselves. Skip
this option entirely; use [Option 2 — OpenAI-compatible
passthrough](#option-2--openai-compatible-passthrough) and point it at
the engine's `/v1/` URL. The node sees one upstream, the engine
sees the `model` field, no per-model node bookkeeping.

**Path B — one node per local model.** Use this when you want
the supervised llama.cpp path (no separate engine daemon to install)
across multiple models — say, a 7B on one GPU and a 70B on another.
Run one node process per model. The ZeroSignal proxy routes by the
request's `model` field across the operator directory, so two nodes
each pinned to a different model compose into one "this operator
serves X and Y" surface client-side.

Each node in path B needs:

- Its own `config.yaml` with one entry under `llm.local.models` and a
  matching `zs.models[<id>]` entry (with `pricing` and `context`
  sub-fields).
- Its own `server.listen` port (front each with its own TLS host or
  path, however your reverse proxy routes), and its own
  `server.private_listen` port — `/healthz`, `/livez` and `/metrics` collide if
  two nodes try to bind the same private port.
- Its own `zs.settlement_db_path`. Settlement state is per-process;
  sharing a SQLite file across processes is unsupported.

You can share an operator identity between path-B nodes (same
`zs.signing_addr` + signing mnemonic loaded into both processes'
keystore) so the proxy sees them as one operator with two base URLs — or register each as its own
`operator_id` to isolate billing/settlement. If sharing a signing
account, watch its ALGO balance: settle volume sums across all sharing
nodes.

### Option 2 — OpenAI-compatible passthrough

Forwards to any OpenAI-compatible HTTP endpoint. Use this for:

- Real OpenAI / Azure OpenAI (you re-sell their inference)
- Self-hosted vLLM, Ollama, LMStudio, TGI on a separate host
- A third-party gateway or aggregator — OpenRouter
  (`https://openrouter.ai/api/v1`), Anthropic's OpenAI-compat surface, etc.
  See [Aggregator backends](#aggregator-backends-openrouter) below: they price
  differently from a single-vendor upstream, and the difference costs money.

```yaml
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "https://api.openai.com/v1"
    # api_key is read from NODE_LLM_OPENAI_API_KEY — never put it in YAML
    timeout: "0s"                                # 0 = disabled (required for streams)
    translate_responses_to_chat: false           # true for backends without a native /v1/responses (most self-hosted)
    max_retries: 2                               # transient-error retries (0 disables)
    retry_base_delay: "250ms"                    # first backoff; doubles per attempt (jittered)
    retry_max_delay: "2s"                        # per-attempt cap (also clamps upstream Retry-After)
    retry_total_cap: "5s"                        # ceiling on total backoff across all retries
```

```bash
export NODE_LLM_OPENAI_API_KEY=sk-...
```

`base_url` is the upstream's OpenAI-compatible **API root** — the node
appends bare endpoint paths (`/chat/completions`, `/responses`, `/models`)
directly. Include the version segment (typically `/v1`) yourself.
Upstreams that are not `/v1`-rooted (e.g. z.ai, whose endpoint is
`https://api.z.ai/api/paas/v4/chat/completions`) are supported by setting
`base_url` to the full prefix:

```yaml
    base_url: "https://api.z.ai/api/paas/v4"
```

`translate_responses_to_chat: true` makes the node emulate `/v1/responses`
on top of `/v1/chat/completions`. Set it by what your backend implements:
llama.cpp's server and Ollama serve only `/v1/chat/completions`, so they need
`true` (as does vLLM/TGI unless you've enabled their Responses endpoint). Leave it
`false` for a backend with a native `/v1/responses` — OpenAI, Azure OpenAI, and
LM Studio. When translating, the node drops `previous_response_id` (chat
completions is stateless and has no equivalent), maps the Responses `reasoning`
object's `effort` onto chat's top-level `reasoning_effort` scalar and drops the
rest of it (`summary` has no chat equivalent), and emits an empty
`response.id` so clients don't try to chain turns server-side against a stateless
backend.

**Getting this wrong now stops the node at startup.** Any node that serves chat
is expected to answer `/v1/responses` (image-only and relay-only nodes serve
neither endpoint and are exempt). Nothing advertises whether yours does, so a
client that sends a Responses request to an operator whose backend lacks the
route simply fails — it has no way to pick someone else.

So when `translate_responses_to_chat` is `false`, the node sends a throwaway
request to your backend's `/v1/responses` at boot for each chat model in
`zs.models` — each names the model but carries no input, so it generates nothing
and costs nothing — and refuses to start if the backend answers 404, 405 or 501
for any of them. A gateway can expose the route for some models only (Tinfoil's
`llama3-3-70b` lacks it), so the error names the model:

```
startup /v1/responses check failed: model "llama3-3-70b": upstream does not implement /v1/responses:
upstream returned 404 for POST /responses — set llm.openai.translate_responses_to_chat: true …
```

The fix is usually the one line above. If the backend does not serve that model
at all, remove it from `zs.models` instead. Set it to `true` and the check is skipped entirely
(the node serves the route itself, so there is nothing to ask), which is why you
will see no log line about it in that configuration.

Any other failure — a timeout, a 5xx, an auth error — is not treated as proof the
route is missing: the node logs a warning and starts anyway. The same is true
when your backend advertises no model yet, since a 404 could then just as easily
mean "unknown model". `zs-node doctor` probes the same endpoint and applies the
same rule, so it will confirm a definite 404/405/501 — but it reports anything
else as *inconclusive* too, and cannot turn an ambiguous answer into a verdict.

#### Aggregator backends (OpenRouter)

An aggregator is not a single upstream. It serves one model id from **several
provider endpoints at different prices** and picks one per request, so two
identical requests can cost you very different amounts. Measured on
`google/gemini-3.7-flash` in August 2026: six live endpoints spanning
**$0.1875–$1.35 per 1M input tokens**, a 7.2x spread, and two identical calls
that landed on different endpoints and cost $0.00186 and $0.00924.

That matters because a ticket carries **one** signed rate. If you price from a
model's headline figure you will be paid that rate while being billed the
endpoint's — losing money on every request routed to a dearer one, silently.

`zs-node init` handles this for you: on an OpenRouter `base_url` it reads each
selected model's per-endpoint rate cards and prices from the **worst** endpoint,
noting the spread in the generated config's comments. You can always lower the
rate afterwards; just know what you are choosing when you do. Both public
catalogs quote the cheap end (models.dev and OpenRouter's own `/v1/models` both
say $0.375/M for the model above), so a hand-written config is the case that
under-prices. Prices also move after you set yours, so run `zs-node doctor`
from time to time: it compares each rate, long-context rates included, with
the serving endpoints a request from your node can reach (only the
zero-data-retention ones unless you set `llm.allow_upstream_retention`, and no
flex or priority endpoints unless the model id ends `:floor` or `:nitro`), and
warns on a rate below the cheapest or the dearest of them.

Two related consequences of endpoint rotation:

- **Cached-read discounts are intermittent.** A prompt cache lives on the
  endpoint that built it, so a request routed elsewhere reports
  `cached_tokens: 0` and bills at the full input rate. This is upstream
  behaviour, not a node bug — set `cache_read_rate` anyway (see below); it just
  won't apply to every request.
- **Some catalog entries can't be served at all** and the wizard drops them:
  `:batch` variants (asynchronous batch endpoints, no live route — 60 of
  OpenRouter's 416 models) and meta-routers such as `openrouter/auto`, which
  publish a negative price because their cost depends on what they route to.

**Set `cache_read_rate`.** It is optional and, when omitted, resolves to your
`input_rate` — so cached reads bill at full price with nothing reported anywhere.
`zs-node init` derives it for you; add it by hand if you wrote the config
yourself:

```yaml
    pricing:
      input_rate: 1.35            # USD per 1M input tokens
      output_rate: 6.75
      cache_read_rate: 0.135      # the discounted rate for the cached subset
```

**Debugging upstream rejections (`debug_dump_errors`, dev-only).** When an
OpenAI-compatible upstream rejects a request — a vLLM/Pydantic `"N validation
errors"`, a strict gateway's opaque `400`, a `context_length_exceeded` — the
client sees the sealed error but you can't easily tell what bytes the node
actually sent. Set `debug_dump_errors: true` (or
`NODE_LLM_OPENAI_DEBUG_DUMP_ERRORS=true`) and the node prints, to **stderr**,
a human-readable dump on every non-2xx upstream response: the request body it
sent, the upstream's response body (both pretty-printed), and the upstream's
`error.message` rendered with real newlines instead of escaped `\n`. It is
**off by default and dev-only** — it writes decrypted prompt/response content
to stderr, deliberately bypassing the [prompt/response non-retention
guarantee](#privacy-invariant-prompts-and-responses-are-never-retained), so it logs a loud
startup WARN whenever it's on and is a **hard startup error** under
`tee.mode != none`. Never enable it on a production node serving real payers.
The dump goes only to stderr (never through the structured logger), so it
won't leak into a log shipper, and large image-tool turns will produce large
dumps (base64 data URLs are emitted in full).

**Inspecting upstream token usage (`log_raw_usage`).** To see exactly what
token-usage object an OpenAI-compatible upstream returns — including
cached-token fields the node may not yet interpret — set `log_raw_usage: true`
(or `NODE_LLM_OPENAI_LOG_RAW_USAGE=true`). The node then emits a `"raw upstream
usage"` INFO line carrying the upstream's `usage` object **verbatim** for every
response (and, on `/v1/responses` requests served via
`translate_responses_to_chat`, the upstream's true chat usage *before* it is
translated). Unlike `debug_dump_errors` this is **privacy-safe** — the `usage`
object is counts-only (no prompt or response content) — so it is **not** gated
by `tee.mode`. It is off by default only to avoid log noise; turn it on for a
capture run when verifying whether a provider (z.ai/GLM, vLLM, SGLang, DeepSeek)
actually reports cached-token counts, then turn it back off.

**Cached-token pricing (`cache_read_rate`).** Many upstreams serve part of a
prompt from a prefix/prompt cache and report that subset as a "cached" token
count. You can pass that saving through to the payer with an optional
`cache_read_rate` on any `pricing` block (or `default_pricing`) — the USD/1M
rate applied to the cached-read subset of the input, billed instead of
`input_rate` for those tokens:

```yaml
zs:
  default_pricing:
    input_rate: 0.15
    output_rate: 0.60
    cache_read_rate: 0.0375   # ~25% of input_rate — OpenAI-style cached discount
```

- **Optional.** Omit it and cached reads bill at `input_rate` — no discount
  unless you set it. `0` means cached reads are **free**; any value `≤ input_rate`
  is a discount.
- **The discount only applies when your upstream actually reports a cached
  count.** Confirm what yours reports with `log_raw_usage` (above). Coverage:
  - **OpenAI, z.ai / GLM, SGLang** — report `prompt_tokens_details.cached_tokens`
    (z.ai/GLM caches aggressively — ~96% hit ratios are common).
  - **DeepSeek** — reports `prompt_cache_hit_tokens` (a different, top-level
    field); the node normalizes it, so the discount still applies.
  - **vLLM** — prefix caching is on by default, but the count only appears in
    `usage` when the server is started with **`--enable-prompt-tokens-details`**
    (off by default). Add that flag, or the discount is a no-op.
  - **Vertex / Gemini** — implicit caching, surfaced via the responses shape.
  - **llama.cpp** — reports `prompt_tokens_details` natively.
  - **LM Studio, Ollama** — do **not** surface a cached count, so
    `cache_read_rate` is a harmless no-op there (everything bills at
    `input_rate`).
- The `max_price` your escrow locks is unchanged — a cache read is a strict
  discount, so it only ever *lowers* the final `amount_charged`.
- **Advertised on `/v1/zs/details`.** A real discount is published as
  `cache_read_rate_usd_per_1m` on each model entry, so clients can show the lower
  cached rate before a request (the chat app renders a "Cached input" row in the
  model's pricing detail). The field is emitted **only** when the rate is
  genuinely below `input_rate`; an unset rate (no discount) advertises nothing,
  and a `0` advertises as *free cached reads*. It's advisory — the authoritative
  per-request rate is still the one pinned into the signed ticket.

**Long-context surcharge (`long_context`).** Some upstreams — xAI/Grok most
notably — price with a **context-size cliff**: below a prompt-token threshold you
pay one rate, at/above it you pay a higher rate for **every token in the request**
(input, cached, and output all step up). Declare it with a `long_context` block on
any `pricing` (or `default_pricing`) so a big-context request bills correctly
instead of being rejected:

```yaml
zs:
  models:
    grok-4.5:
      pricing:
        input_rate: 2.0          # base (below-threshold) tier
        output_rate: 6.0
        cache_read_rate: 0.30
        long_context:
          threshold_tokens: 200000   # prompt tokens at/above which the high tier applies
          input_rate: 4.0            # high rates — must be >= their base counterparts
          output_rate: 12.0
          cache_read_rate: 0.60      # optional — omitted, the base discount is carried forward
      context:
        context_window: 256000       # the model's TRUE max — see below
```

- **The tier is decided by the prompt (input) tokens alone.** A request whose
  reserved `input_count` reaches `threshold_tokens` is billed at the high rates
  for the whole request; output tokens bill at the high output rate but never
  decide the tier. The node resolves this once at reserve and pins the
  tier-appropriate rates onto the signed ticket, so the payer's price gate agrees
  deterministically.
- **High rates must be a surcharge.** `input_rate`/`output_rate` are **required**
  and each must be `≥` its base counterpart, and the high `cache_read_rate` must be
  `≤` the high `input_rate` (same in-tier rule as the base). A tier on a fully-free
  model (both base rates `0`) is rejected. The node validates all of this at
  startup.
- **A base cache-read discount carries into the high tier automatically.** Leave
  the high `cache_read_rate` unset and the node scales your base discount by the
  same step-up the input rate takes — `0.30 × (4.0 / 2.0) = 0.60`, which is exactly
  xAI's published high-tier cached rate. Set it explicitly if your upstream prices
  it differently. What you may **not** do is explicitly set it at or above the high
  `input_rate` (i.e. declare *no* high-tier discount) while the base tier has one:
  the node rejects that at startup, for a compatibility reason worth knowing. A
  rate is only advertised when it's a real discount on its own tier, so an
  undiscounted high rate is never published — and a payer still running a
  pre-`long_context` build then bounds your high-tier ticket's cache-read rate
  against the *base* discount and refuses it, silently dropping you from their
  operator pool until the whole fleet upgrades. A model with no base
  `cache_read_rate` is unaffected: unset there still means "no discount".
- **Set `context_window` to the model's true max — the node enforces it.**
  With `long_context` configured, a >threshold request is admitted and billed at
  the high tier, so there is no reason to cap `context.context_window` at the
  threshold (e.g. `200000`) to keep a single flat rate from under-billing it.
  Capping it there is a **startup error**: `threshold_tokens` must be
  strictly below `context_window`, because reserve clamps `input_count` to
  `context_window − max_output_count`, so a threshold at or above the window can
  never be reached and the surcharge would never bill a single request. (Omit
  `context_window` entirely and the check doesn't apply — discovery supplies the
  ceiling at runtime.)
- **A high reserve does not mean a high bill.** The reserved `input_count` is an
  upper bound, not a measurement: callers fold tool-loop headroom into it
  (`max_tool_iterations × tool_headroom_per_iteration`), and a `previous_response_id`
  continuation must reserve the model's whole worst case because the node cannot
  see the hidden history — so with a raised `context_window` those requests reserve
  above the threshold no matter how short the actual prompt is. A tool loop is also
  N upstream calls whose aggregate the receipt bills but which the upstream never
  tiered together. The node therefore **re-checks the tier at settle against the
  prompt actually sent** (the largest single upstream call, which is exactly what
  the upstream tiered on) and bills the base rates when it never reached the
  threshold. It only ever steps *down*: a request whose measured prompt did cross
  the threshold but whose ticket was signed at the base rate keeps the base rate.
  Look for `receipt: long-context tier stepped down to base rates` in the log to
  see it happen.
- **Advertised on `/v1/zs/details`** as `long_context_threshold_tokens` plus the
  three `long_context_*_rate_usd_per_1m` fields, so the chat app previews the high
  price for a long prompt and shows an "Above `<threshold>`" row in the model's
  pricing detail. Advisory, like the base rate card.
- **`init` wizard.** When the model declares a context tier in the models.dev
  catalog (xAI/Grok do, under `cost.tiers`), `zs-node init` **auto-seeds** the
  `long_context` block for you — the high rates grossed up by the same margin as
  the base, the threshold copied verbatim, and `context_window` set from the
  catalog's true max. You only hand-write the block for a backend the catalog
  doesn't cover.

**Transient-error retry.** When the upstream returns `429`, `502`, `503`,
or `504` (rate-limited / overloaded — e.g. z.ai's "service may be
temporarily overloaded"), or the connection fails before any response, the
node retries the request **in place** before surfacing an error — but only
in the safe window before any streamed token has been sent. The budget is
deliberately conservative so the user isn't left waiting: `max_retries: 2`
attempts after the first, exponential backoff with jitter starting at
`retry_base_delay`, each backoff capped at `retry_max_delay`, and the
cumulative backoff bounded by `retry_total_cap`. A `Retry-After` header
from the upstream is honored (clamped to `retry_max_delay`). Set
`max_retries: 0` to disable retries. When retries are exhausted the client
receives a clear `provider_overloaded` error ("the service is busy, try
again") rather than a generic model-failure message. These knobs override
via `NODE_LLM_OPENAI_MAX_RETRIES`, `NODE_LLM_OPENAI_RETRY_BASE_DELAY`,
`NODE_LLM_OPENAI_RETRY_MAX_DELAY`, and `NODE_LLM_OPENAI_RETRY_TOTAL_CAP`,
and apply to the `openai_passthrough`, `lmstudio`, `llamacpp`, and `kronk`
providers.

**vLLM / SGLang context-window discovery.** Both decorate `/v1/models`
with a `max_model_len` field per model that reflects the runtime cap
(`--max-model-len` on vLLM). The node reads this opportunistically and
uses it as the model's `context_window` on `/v1/zs/details` and as
the reserve-time admission ceiling — so a vLLM server started with
`--max-model-len 32768` against a model whose card advertises 64k
correctly advertises and enforces 32k. Real OpenAI omits the field, so
this is a safe no-op there. Discovery refreshes on the [upstream
health-check](#upstream-health-check) cadence (`llm.health_check.interval`,
default 30s), so restarting vLLM with a new `--max-model-len` is reflected on
the next probe. To pin a tighter ceiling than vLLM's runtime cap (e.g.,
to leave headroom for tool-call expansion), set
`zs.models[<model_id>].context.context_window` — explicit config
always wins over discovery.

**Moonshot / Kimi extended discovery.** Moonshot-family upstreams (the
Kimi API, and gateways that mirror its schema) decorate `/v1/models` with
an extended per-model card, and the node reads it opportunistically — the
same way it reads vLLM's `max_model_len` above. When present, these fields
populate the model's metadata on `/v1/zs/details`:

| `/v1/models` field | Advertised as |
|---|---|
| `context_length` | `context_window` (used only when `max_model_len` is absent) |
| `supports_image_in` / `supports_video_in` | `input_modalities` (`["text","image","video"]`) |
| `supports_reasoning` | a reasoning model (Reasoning badge) |
| `reasoning_efforts` / `think_efforts` | the reasoning `allowed_efforts` + `default_effort` |
| `owned_by: moonshot` | tool-use capability (the whole Kimi family supports function-calling) |

Only fields the upstream actually sends are read — a plain OpenAI or vanilla
vLLM `/v1/models` (which carry none of these) is a safe no-op, exactly as with
`max_model_len`.

Because Kimi's card carries all of it, the config for a Kimi upstream is
minimal — the model id and a `pricing` block. Context window, modalities,
reasoning + effort tiers, and tool use are all discovered; `pricing` is the one
thing the node never discovers, so you must declare it (or set
`default_pricing`):

```yaml
zs:
  models:
    kimi-k3:
      pricing:
        input_rate: 0.60     # USD / 1M tokens — your resale rate (never discovered)
        output_rate: 2.50
```

Add a `context` block **only to override** discovery — **explicit config always
wins** — and only for the field you're changing; discovery still fills the rest.
Typical reasons: pin a tighter context window than the card's (e.g. to leave
tool-loop headroom), or correct a taxonomy the upstream advertises incompletely:

```yaml
    kimi-k3:
      context:
        context_window: 262144   # cap below the card's 1M
      pricing:
        input_rate: 0.60
        output_rate: 2.50
```

Discovery refreshes on the [upstream health-check](#upstream-health-check)
cadence, so a model added or re-carded upstream is picked up on the next probe.

**xAI / Grok.** Grok is a closed-weights hosted vendor reached exactly like
z.ai — `openai_passthrough` pointed at xAI's OpenAI-compatible API root
(`https://api.x.ai/v1`). Its model ids (`grok-4.5`, `grok-4.3`, `grok-4`, …)
are frontier-whitelisted, so no `source` pointer is needed. Unlike the Kimi
API, xAI's `/v1/models` carries no capability card — discovery sees a plain
OpenAI entry — so declare the model's capabilities in config:

```yaml
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "https://api.x.ai/v1"
    # api_key is read from NODE_LLM_OPENAI_API_KEY — never put it in YAML
    # translate_responses_to_chat defaults to false — Grok serves /v1/responses
    # natively; set it true only if you hit a Responses-shape rejection.
    # Zero Data Retention is REQUIRED for xAI (enforced automatically, see below).
zs:
  models:
    grok-4.5:
      pricing:
        input_rate: 2.0        # USD / 1M — xAI's ≤200K-context tier
        output_rate: 6.0
        cache_read_rate: 0.30  # Grok reports prompt_tokens_details.cached_tokens
      context:
        context_window: 200000 # xAI charges more above 200K; advertise the 200K tier so a
                               # single flat rate can't under-bill a long-context request
        reasoning:
          supported: true      # required — openai_passthrough discovery can't signal it
        tool_use: true
```

```bash
export NODE_LLM_OPENAI_API_KEY=xai-...
```

`reasoning.supported: true` is load-bearing: besides advertising the Reasoning
badge on `/v1/zs/details`, it's the flag that keeps the model's reasoning
replayed across tool-loop turns. Grok surfaces its chain-of-thought as
`reasoning_content` and its cached tokens as
`prompt_tokens_details.cached_tokens` — both shapes the node already handles,
so nothing else is Grok-specific.

**Zero data retention (xAI-only, always enforced — no opt-out).**
xAI stores every API request and response for 30 days by default (encrypted, not
used for training) — a separate setting from `store` (`store: false`, which the
node always injects when the caller omits it, does **not** disable this audit
retention). The only way to get non-retention on xAI is org-level **Zero Data
Retention**, a team-wide toggle you enable in the xAI console (**Team Settings →
Zero Data Retention**). xAI then returns `x-zero-data-retention: true` on every
response.

To keep the network's privacy promise honest, the node **refuses to serve an
xAI backend that does not confirm ZDR**. This is enforced **automatically and
unconditionally** whenever `base_url` resolves to xAI (any `api.x.ai` endpoint)
— there is no config knob to turn it off. So before you point a node at xAI,
enable ZDR for that API key's team in the xAI console. Concretely:

- **At startup the node refuses to boot.** The node already runs a one-shot
  usage-reporting probe at boot — a real, minimal inference — so the ZDR guard
  inspects that response too. If xAI doesn't confirm ZDR the probe fails and the
  process exits non-zero. Grep for `startup usage-reporting probe failed` with a
  `zero_data_retention_required` cause. Enable ZDR in the xAI console, then
  restart. A full `zs-node doctor` run reads the same header on each model's
  test completion and fails before you start the node.
- **While serving, each request is refused individually.** If ZDR is turned off
  under a running node, every prompt-carrying request comes back as a sealed
  `zero_data_retention_required` error with a **zero-cost** receipt (the payer is
  not charged). The refusal is raised on the *response*, before any stream frame
  is emitted, so nothing reaches the caller. The image path enforces the same
  guard.

There is deliberately **no periodic ZDR health probe** and no degraded
"advertises zero models until confirmed" state — a node either boots with ZDR
confirmed or doesn't come up, which fails loudly rather than sitting in a state
an operator has to notice. `llm.health_check.interval` has nothing to do with
ZDR; it governs backend reachability only.

One consequence worth planning for: because the check rides a real inference,
a node whose xAI team has ZDR switched off will **crash-loop** rather than serve
— intended, but it means a supervisor restarting the node re-runs the (tiny)
probe each attempt. Fix the console setting rather than adding restart backoff.

**Output watermarking (xAI-only, always refused — no opt-out).**
From 7 November 2026, xAI watermarks text output by default from grok-4.7,
grok-4.6, grok-4.5, grok-4.3, grok-4.20-reasoning, grok-4.20-non-reasoning and
grok-4.20-multi-agent. The watermark changes which tokens the model picks; it
adds no visible characters. There is no API parameter to turn it off. It is a
per-model **team** setting in the xAI console: **Team settings → Model output
watermarking**, which reads *On (all models)*, *Off (all models)*, or *Custom*.
xAI reports a watermarked response with the header `x-watermark: true`.

The node **refuses any xAI response marked `x-watermark: true`**, automatically
whenever `base_url` resolves to xAI, with no config knob. Turn watermarking off
for every model you serve before pointing a node at xAI. Changes take up to five
minutes to reach new requests. xAI's console asks you to confirm, when you opt
out, that an exception under applicable law applies to your use, and makes you
solely responsible for any marking or disclosure requirement. Check that this
holds for you before you opt out. Concretely:

- **At startup the node refuses to boot.** Because the setting is per model,
  the node runs one minimal real inference for **each** declared text model,
  a tiny per-boot charge per model. If any comes back watermarked the process
  exits non-zero with a `watermarked_output_refused` cause naming the model:
  grep for `startup output-watermark check failed`, or `startup usage-reporting
  probe failed` if the usage probe's model caught it first. A probe that fails
  for another reason, such as a 5xx, logs a warning and the node starts; a
  timeout also skips the remaining models. The per-request check still holds.
  A full `zs-node doctor` run reads the same header on each model's one-token
  test completion, so it names a watermarked model before you start the node.
- **While serving, each request is refused individually**, with a sealed
  `watermarked_output_refused` error and a **zero-cost** receipt. A
  non-streaming request gets a `403`; a streaming one gets the error as a
  sealed frame, then the receipt and `[DONE]`, with no content before it. This
  covers models the node only advertises through `default_pricing` discovery,
  which the boot check does not probe. The image path checks the same header.

xAI can lock watermarking on for some models: they are listed in the console
dialog but can't be turned off there. Ask your team admin, then support@x.ai.
A node cannot serve a locked model. Remove it from `zs.models`, and if you set
`default_pricing`, note that discovery still advertises it and every request to
it is refused.

**Zero data retention (OpenRouter — pinned per request, on by default).**
When `base_url` resolves to OpenRouter (`openrouter.ai`), the node sets
`provider.zdr: true` and `provider.data_collection: "deny"` on every
prompt-carrying body, text and image alike. Same policy as the xAI gate, opposite
mechanism: xAI *confirms* what your org already set, so the node checks the
response; OpenRouter lets the *request* decide, so the node pins it.

Your OpenRouter dashboard cannot weaken this, which is the point — OpenRouter's
privacy controls are documented as tighten-only (request-level `zdr` is an OR
with the account and guardrail settings; guardrails can only get more
restrictive). It also closes the **Data Training** block, which is separate from
ZDR and ships with "Allow free endpoints that train on request data" **on**.
A caller-supplied `provider` object keeps its routing keys (`order`, `only`,
`sort`, `max_price`) and loses those two.

The cost: **a model with no ZDR endpoint on OpenRouter cannot be served.** The
pin makes it unroutable rather than unprotected. At startup the node checks every
declared model against OpenRouter's public ZDR endpoint listing (an
unauthenticated GET — no key, no tokens, no per-boot charge) and **refuses to
boot**, naming the model:

```
startup zero-data-retention coverage check failed
  text route: OpenRouter publishes no zero-data-retention endpoint for this
  model ...: meta/llama-guard
```

Drop the model or serve it from another upstream. `:free` variants are the usual
offender. If the listing can't be read at all — OpenRouter down, a partial
response — the node **warns and starts**: absence from an incomplete view is not
evidence, and every request still pins the constraints regardless. That direction
is deliberate; the alternative would let one bad minute at openrouter.ai take
every OpenRouter node down at once.

A body the node cannot annotate (not a JSON object, or a `provider` field that
isn't one) is refused **before egress** with a sealed
`403 upstream_privacy_required` and a **zero-cost** receipt. This is the one
request-shaping step that fails a request rather than forwarding unshaped — the
others tune upstream behavior, this one *is* the privacy guarantee. The multipart
`/images/edits` path is refused on an OpenRouter backend for the same reason:
`provider` is a JSON field and form-data cannot carry it.

**Releasing the pin (`allow_upstream_retention`).** If you need to serve a model
OpenRouter has no zero-retention route for, and you accept what that means, you
can turn the pin off — per route, because the two can point at different
upstreams:

```yaml
llm:
  allow_upstream_retention: true
image_llm:
  allow_upstream_retention: true   # independent of the text route
```

The node then boots, serves that model, and sends an unconstrained body. Read all
four consequences before you set it:

1. **Retention is no longer required.** A retaining endpoint can serve your
   payers' prompts.
2. **`data_collection: "deny"` goes with it.** That re-opens the Data Training
   block described above — which ships with *"Allow free endpoints that train on
   request data"* **on**. This is the half the key's name doesn't say, and it is
   a separate setting from ZDR.
3. **This route advertises no `upstream_enforced` tier.** Payers choosing an
   operator see no retention guarantee from you, which is the honest reading and
   also means your `config_hash` changes.
4. **Both keys become caller-writable.** Only the proxy strips a caller's
   `provider` object; a client talking straight to your node can now set
   `data_collection` itself.

Two things it does *not* do: it never touches the xAI gate (that one only reads a
header xAI already sends, so it stays unconditional), and it has no effect on any
upstream that isn't OpenRouter. `zs-node doctor` warns both when it is live and
when it is set somewhere it does nothing — the second usually means it outlived
the `base_url` it was written for. Removing the key restores the pin.

One knock-on worth knowing: with the pin released there is no longer a derived
tier, so an `upstream_zdr_declared` that doctor previously reported as having *no
effect here* becomes live and starts advertising `operator_declared`.

**Declaring retention your node can't check (`upstream_zdr_declared`).** On an
upstream with no mechanism to pin or confirm — a first-party OpenAI or Azure key,
a Vertex contract, a runtime on hardware you own — the node advertises nothing by
default. If you hold a real zero-retention agreement, say so:

```yaml
llm:
  upstream_zdr_declared: true
image_llm:
  upstream_zdr_declared: true   # independent; the two routes can differ
```

It advertises `retention: operator_declared`, the weakest tier and the only one
an operator can set — deliberately a bool rather than a tier string, so it can
only ever say "I declare", never claim evidence the node didn't gather. It is
ignored wherever the node already derives a tier, so it can neither upgrade nor
downgrade a checked node; `zs-node doctor` warns when one is set with no effect,
which usually means it outlived the `base_url` it was written for.

**What gets advertised.** Each model on `/v1/zs/details` carries a `retention`
value, strongest evidence first: `tee_attested`, `upstream_confirmed` (xAI),
`upstream_enforced` (OpenRouter), `no_upstream` (local weights or a loopback
runtime), `operator_declared`, or absent for "unknown" — which is the honest
state of most hosted upstreams and is **not** read as "retains". The ranking is
by evidence, not by privacy: every tier below `tee_attested` describes the
*destination* only and says nothing about whether the node logged the prompt on
the way past, which is why `no_upstream` sorts below two tiers that ship the
prompt to a third party. "Destination" means the endpoint that answered:
`upstream_enforced` is asserted rather than confirmed back, and where the
upstream is a broker it says nothing about the broker itself, whose own
retention is a separate account setting the pin does not reach. It never
affects routing — it is node-authored with nothing corroborating it. See
[`SPEC.md`](https://github.com/TxnLab/zerosignal/blob/main/SPEC.md) § 3c.

**Per-call tool pricing (`zs.tool_pricing`).** Frontier upstreams charge you,
the operator, a **per-call fee** when a request uses their **server-side tools**
— xAI web search / X search / code execution ($5 per 1,000 calls), OpenAI web
search (~$0.01/call), Kimi `$web_search` — on top of tokens. The node does not
bill these unless you price them, and **by default it strips any unpriced vendor
server-side tool from the request** so you are never charged for something a
client sent that you didn't reserve for. Tools nobody charges per call for are
**not** stripped — see the rules below. To offer the billable ones (so a vendor
harness like Codex/opencode keeps working through the proxy) and get paid, price
them:

```yaml
zs:
  tool_pricing:
    tools:                              # per-call price, USD per 1,000 calls
      web_search:      { usd_per_1k_calls: 6.00 }   # your cost + markup
      x_search:        { usd_per_1k_calls: 6.00 }
      code_interpreter:{ usd_per_1k_calls: 6.00 }
      zs_web_search:   { usd_per_1k_calls: 4.00 }   # also prices the node's OWN tools
      zs_web_read:     { usd_per_1k_calls: 2.00 }
    default_usd_per_1k_calls: 6.00       # catch-all for any UNNAMED vendor tool
    vendor:
      dialect: auto                      # auto|openai|xai|zai|moonshot|openrouter|generic
      call_cap: 16                       # per-request cap; injected as max_tool_calls / max_turns
      tokens_per_call: 3000              # est. input-token inflation per call (search results re-prefilled)
      chat_server_tools: strip           # strip (default) | allow — vendor tools on /v1/chat/completions
```

Rules: a **not-billed** tool type — `mcp` (remote MCP connectors), `custom`,
`local_shell`, `apply_patch`, `computer_use`, `shell` with
`environment.type: "local"`, and Anthropic's `bash` / `text_editor` — passes
through untouched and is never billed, because no upstream charges a per-call fee
for it (these cost tokens, not calls, so stripping them would break a caller's
harness for nothing). The catch-all never reaches them. Only the vendor-*hosted*
one (`mcp`) can be priced, and only by naming it — the caller-executed ones are
rejected at startup, since your caller runs them and no vendor ever reports a
call for the node to meter. A surviving hosted tool still counts against
`call_cap` even at rate 0, because its results inflate the context. A **vendor** tool bills at its named rate, else the
`default_usd_per_1k_calls` catch-all, else it is **stripped**. A **node `zs_`
tool** bills only when named (the catch-all never applies to `zs_`, so it can't
accidentally start charging for your own search); unnamed `zs_` tools stay
**free**. Every fee rides the
receipt's tool-fee line and is capped at the ticket's reserved `max_price` (the
`call_cap` — enforced via the upstream's own cap knob — plus `tokens_per_call`
size that reserve, so you're made whole rather than eating overage). Per-model
overrides go under `zs.models[id].tool_pricing`. Omit the whole block and vendor
server-side tools are stripped (default-deny) and `zs_` tools are free — the
token-only path is byte-identical to before. Rates are advertised on
`/v1/zs/details` so the proxy/client size the reserve. Turn on
`llm.openai.log_raw_usage: true` briefly to confirm your upstream's `usage`
tool-call counts before going live. For copy-paste per-vendor blocks (xAI, OpenAI,
Kimi — the tool names each offers and current list prices, plus why Gemini/
Anthropic don't fit yet), see the ZeroSignal operator wiki's "Per-call tool
pricing → Examples by vendor".

**If your upstream doesn't charge per call**, say so with a catch-all of zero:
`default_usd_per_1k_calls: 0`. That is not the same as omitting the block — a
zero catch-all means every vendor server-side tool is **passed through and billed
nothing**, rather than stripped. It is the right setting for a self-hosted or
open-weight upstream (vLLM, SGLang, llama.cpp, LM Studio) that has no hosted
tools to bill for, and for any provider that folds tool cost into its token
rates. The same works per tool: `web_search: { usd_per_1k_calls: 0 }` offers just
that one for free. Note the per-request `call_cap` still applies once a catch-all exists (default 16, injected as `max_tool_calls` on the Responses API), so raise
`vendor.call_cap` if you want genuinely uncapped pass-through, or use
`vendor.enabled: false` to skip vendor handling altogether.

If a caller reports a tool going missing, grep the node log for
`tool pricing stripped a vendor server-side tool from a request` — it names the
tool and the model, once per name, and the rest of the line gives the remedy that
actually applies (an already-priced tool dropped by strict chat gets different
advice from an unpriced one). Note two of the names it can report —
`search_parameters` and `web_search_options` — are top-level chat fields rather
than tools, and follow the `web_search` rate. Tool names only; never arguments or
request content.

Two things to know before you turn it on:

- **Behavior change for anyone forwarding vendor tools today.** Default-deny is
  new: a node that currently lets a client's `web_search` (or xAI
  `search_parameters`) reach the upstream will start **stripping** it after this
  upgrade until you price it (or set `vendor.enabled: false` to pass it through
  unpriced at your own cost). If you already rely on server-side tools reaching
  the upstream, price them or opt out explicitly. This does **not** apply to the
  not-billed types above — those keep reaching the upstream while they stay
  unpriced, so a Codex or opencode session leaning on MCP, freeform tools, or a
  local shell is unaffected. (Giving `mcp` a rate promotes it to the billable
  tier, which also subjects it to `chat_server_tools` on chat.)
- **The reserve is sized per-model, not per-request.** A tool-pricing model folds
  the worst-case tool headroom (`max_tool_iterations × zs_rate` + `call_cap ×
  vendor_rate` + token inflation) into `max_price` for **every** reserve against
  it — even a plain no-tools chat turn — so callers lock that headroom up front
  and it is refunded at settlement. Keep `call_cap` and `tokens_per_call` sized to
  a realistic worst case, not a paranoid one, so plain requests don't lock more
  USDC than needed. On `/v1/chat/completions` the `call_cap` is **not** enforceable
  upstream (no cap knob there — only the Responses API has one), so by **default
  the node strips vendor server-side tools from chat requests** (`vendor.
  chat_server_tools: strip`) rather than run them uncapped — including the
  top-level chat search fields that aren't tool entries (`search_parameters`,
  `web_search_options`). This also stops a client using the chat endpoint to
  force calls you can't bound. Set `chat_server_tools: allow` to offer them on
  chat and accept eating any overage beyond the reserve. The primary, capped
  surface is the Responses API. (A dedicated search model — `gpt-4o-search-preview`,
  Perplexity `sonar` — searches inherently, not via a strippable field; price
  such a model to cover it.) A tool priced at exactly `0` is the one exception:
  it survives strict chat, because the rule exists to stop an uncapped
  **per-call** overage and at a rate of zero there isn't one. For the two
  top-level fields it is the **`web_search`** rate specifically that decides —
  pricing some other tool at zero won't retain them. The call can still inflate
  input tokens, which the input budget governs on both endpoints.

**Realistic reserve sizing (`zs.reserve`).** The escrow reserve a caller
locks per request is sized from the *actual* request body plus a tool-loop
headroom term, not the model's full context window — so a small question
against a 1M-context model locks only cents, not several dollars of the payer's
USDC. The node caps the caller's declared `input_count` at
`context_window − max_output` and never raises it. Because the reserve is
realistic, the node reconciles actual usage against it at inference time. That
check is **on by default** (`enforce_input_budget: true`) — it is the
operator's protection against a
payer that under-declares `input_count`: a plain request that exceeds its
reserve is rejected before any upstream call (zero-cost, refunded in full), and
a tool loop is cut off at the budget boundary while still returning a final
answer. A plain turn is never false-rejected — the node re-measures the body
with the same bound the caller sized from, so they match within tolerance. A
long prompt whose reserve is already at the `context_window − max_output` cap
is forwarded rather than refused, up to three times the budget: the bound runs
about twice a real tokenizer, so the backend decides whether it fits, and a
too-long refusal reaches the payer as `context_length_exceeded` at zero cost
(metric outcome `forwarded`). Such a request is not offered your built-in
tools, since one round alone can fill the window; the caller's own tools are
kept. Set
`enforce_input_budget: false` to opt out — for a **trusted single-user node**,
or to run "monitor mode" where over-budget requests are only metered
(`zs_reserve_input_budget_over_total`) and logged but still served, so you can
size the real rate. The node logs a startup WARN when enforcement is off on a
settling node so the exposure isn't silent. (Note: a stale client that predates
headroom'd reserve sizing will have its *tool* loops cut to a single round until
it reloads — plain requests are unaffected.) The node advertises
`zs.reserve.tool_headroom_per_iteration` (default 4000) on `/v1/zs/details` so
clients size a tool-carrying reserve as
`body_bound + max_tool_iterations × tool_headroom_per_iteration`.

That headroom applies **only when the request's tools can actually grow the
context your node measures** — your own `zs_*` built-ins, or a frontier model's
server-side tools that the upstream re-prefills. A body carrying only
caller-executed function tools (a coding agent's shell and edit tools,
client-side MCP) adds **no** headroom: the caller runs each tool itself and
re-issues, and that follow-up request is measured and paid for on its own. So
reserves from agent-style clients are far smaller than the formula alone
suggests — that is correct, not a client bug. Size the value from your tools'
typical result size; note `builtin_tools.web_read.max_bytes` defaults to 64 KiB
of markdown, roughly 16k tokens for a single read, so a node that lowers
`builtin_tools.max_iterations` without raising the headroom can see tool loops
cut short. See `config.example.yaml` for the full block.

### Option 2a — LM Studio (local, runtime-aware)

Same loopback wiring as openai_passthrough, but the node reads
LM Studio's native `/api/v1/models` endpoint to discover per-model
context windows, vision support, and tool-use capability. The
`/v1/zs/details` payload auto-populates with that metadata, so
operators only have to declare **pricing** for each model — context
windows and modalities flow through from LM Studio. (Open-weights ids
also need a `source` under the always-on provenance gate — see [Model
identity](#model-identity-provenance-gate); an LM Studio key like
`qwen2.5-7b-instruct` isn't a resolvable HF repo on its own.)

```yaml
llm:
  provider: "lmstudio"
  openai:
    # base_url defaults to http://localhost:1234/v1 when omitted
    # api_key is optional — LM Studio doesn't authenticate by default
    timeout: "0s"
    # translate_responses_to_chat stays false — LM Studio implements
    # /v1/responses natively (including previous_response_id and
    # reasoning summaries).
```

Discovery refreshes on the [upstream health-check](#upstream-health-check)
cadence (`llm.health_check.interval`, default 30s), so a freshly
loaded/unloaded model in LM Studio is reflected on `/v1/zs/details` on the next
probe. If `models[<id>].context` is set for a given model, that config value
wins — useful for pinning a tighter ceiling than the runtime advertises.

### Option 2b — External llama-server (`provider: "llamacpp"`)

For an externally-running `llama-server` (not the supervised local
provider — see Option 1 for that). Merges `/v1/models` with `/props`
to surface the runtime context size (`n_ctx` from
`default_generation_settings`) and vision support (`modalities.vision`
when an mmproj is loaded) on `/v1/models` and `/v1/zs/details`.

```yaml
llm:
  provider: "llamacpp"
  openai:
    # base_url defaults to http://127.0.0.1:8080/v1 when omitted
    # api_key is optional — llama-server doesn't authenticate by default
    timeout: "0s"
```

llama-server is single-model: each node connects to one running
instance. To serve multiple models, run multiple llama-server
instances behind separate node configs (different listen ports), use
the supervised `provider: "local"` option, or use Kronk (Option 2c),
which pools many GGUFs in one process.

### Option 2c — Kronk (`provider: "kronk"`)

For an externally-running [Kronk](https://github.com/ardanlabs/kronk) server —
llama.cpp linked in-process behind its own Go serving layer, with a **real
multi-model pool** (memory-budget admission, eviction, idle TTL) that
`llama-server` has no equivalent for. One process serves many GGUFs.

```yaml
llm:
  provider: "kronk"
  openai:
    # base_url defaults to http://127.0.0.1:11435/v1 when omitted
    # api_key is optional on an unauthenticated Kronk; required once
    # KRONK_AUTHORIZATION_MODE is anything but `open` (see below)
    timeout: "0s"
    # translate_responses_to_chat stays false — Kronk serves
    # /v1/responses first-class.
```

The node reads Kronk's native `/v1/kronk/models` and `/v1/kronk/catalog` for
capabilities, plus a per-model `/v1/kronk/models/{id}` for the context window and
the admission capacity. Those paths hang off `llm.openai.base_url`, **not** the
host root, so a Kronk behind a path-prefixing reverse proxy works as long as
`base_url` carries the prefix.

**`provider: "kronk"` is required, not an enrichment.** Kronk's `/v1/models` ids
never name the repo the model came from, so under `openai_passthrough` the
[provenance gate](#model-identity-provenance-gate) has nothing checkable to work
with — and which way that fails depends on your Kronk version. Up to v1.31.3 the
ids were bare GGUF file stems (`Qwen3-8B-Q8_0`) and the gate dropped **every**
model from your advertised catalog. From v1.31.4 they are canonical
`unsloth/Qwen3-8B-Q8_0`, which *looks* like a HuggingFace `org/repo` pair and is
not one — the repo is the file's parent directory, typically `…-GGUF` — so the
node derives `hf:unsloth/Qwen3-8B-Q8_0`, a pointer to a repo that does not exist,
and your models get grouped apart from every other operator serving the same
weights. This provider reconstructs the real `hf:<org>/<repo>@<rev>` from Kronk's
models-directory layout (`<org>/<repo>/<file>.gguf`) and supplies it as the
model's source. `zs-node doctor` flags the mismatch if you name the wrong
provider.

**Upgrading Kronk past v1.31.4 requires a config rename.** v1.31.4 canonicalized
model ids to `provider/modelID` and **rejects a bare id with a 400**. The node
forwards your configured id upstream verbatim, so a `zs.models` key left at the
old bare stem loads fine, advertises fine, reserves fine, and then fails every
inference. Rename each key to the id `GET /v1/models` now reports:

```yaml
zs:
  models:
    # before (Kronk <= 1.31.3)
    # Qwen3-8B-Q8_0:
    # after (Kronk >= 1.31.4)
    unsloth/Qwen3-8B-Q8_0:
      pricing: { input_rate: 0.05, output_rate: 0.20 }
```

Kronk's own `~/.kronk/models/model_config.yaml` keys must be canonical too, or
its model pool will not initialize — so do both, then restart both. `zs-node
doctor` reports this as a **failure** and names the exact id to rename to.

**Pull split models by id, never by file URL.** A GGUF larger than
HuggingFace's 50 GB per-file cap ships as several shards
(`…-00001-of-00002.gguf`). Kronk expands a split set into its sibling shards
inside its source resolver, and the pull endpoint consults that resolver **only
when the input is not an `http(s)` URL**. So:

```bash
# Correct — resolves the whole set, plus any projection and MTP companion.
curl -X POST localhost:11435/v1/kronk/models/pull \
  -H 'Content-Type: application/json' \
  -d '{"model_url":"unsloth/gemma-4-31B-it-GGUF:BF16"}'

# Also correct, once the model is in the catalog.
  -d '{"model_url":"unsloth/gemma-4-31B-it-BF16"}'

# WRONG — fetches exactly the one file named and nothing else.
  -d '{"model_url":"https://huggingface.co/unsloth/gemma-4-31B-it-GGUF/resolve/main/…-00001-of-00002.gguf"}'
```

The wrong form fails in a way that points nowhere near the cause: the download
succeeds, the model registers, `GET /v1/models` lists it, and then every
completion returns `500 … failed to load model` because llama.cpp cannot find
the sibling shard. Worse, that pull **persists a catalog entry whose file list
holds one shard**, so re-pulling — by id, by tag, any form — keeps serving the
same truncated answer from cache. Clear it before retrying:

```bash
curl -X DELETE localhost:11435/v1/kronk/catalog/unsloth/gemma-4-31B-it-BF16
```

Leave the model *files* alone when you do; the shards already on disk are not
re-downloaded.

The node now detects the half-pulled state directly: if the runtime reports a
single artifact whose own name says it is one of several, the node advertises
**no** weights digest for that model and logs the shard counts. Before that
check existed, such a model advertised `weights_digest_trust: runtime_attested`
with `weights_registry_match: matched` — both true about the one shard present,
and both reassuring about a model that could not load at all.

Six things to know:

- **Your ticket cap is sized from Kronk's own admission capacity.** Kronk's
  per-model `model_config` publishes `nseq-max` (execution slots),
  `queue-depth` (the admission multiplier), and `admission-capacity` — the total
  it will admit at once, running plus queued. Once a request makes admission
  Kronk guarantees it runs, so `admission-capacity` is the number
  [`max_active_tickets`](#capacity--memory) should match, and `zs-node init`
  writes it for you (collapsed onto the global `zs.max_active_tickets` when every
  model agrees). `zs-node doctor` reports it if the two later drift apart. An
  older Kronk publishing only `nseq-max` yields that conservative number instead
  — the wizard will not assume a queue depth nobody told it about. Pin the value
  by hand if you disagree with it; nothing recomputes it at runtime.
- **The context window is re-read on every probe, never cached.** Kronk locks a
  model's window in when it loads and does not change it underneath a running
  model. But the endpoint the node reads answers with a **VRAM sizing analysis**,
  so for a model that is not currently loaded you get a *recommendation* — and
  the recommendation moves with available memory. The same model can report
  65536 and later 4096 with no restart. Nothing in the response says whether the
  model is loaded. Kronk can evict on memory pressure and, when configured, idle
  TTL, so the node re-reads rather than trusting an earlier answer. If a model's
  advertised window moves on its own, that is why; pin it with
  `models[<id>].context.context_window` if you need it fixed.
- **Idle expiry is disabled by default in Kronk 1.30.8.** The effective
  `KRONK_POOL_TTL` default is now `0`; set a positive duration if you want idle
  models unloaded automatically. A zero TTL does not pin a model: the pool's
  model-count cap, memory-pressure eviction, explicit unload and shutdown still
  remove models. Leave the TTL at `0` unless idle unloading is intentional.
- **Vision needs the projector pulled, not just a vision model.** A multimodal
  GGUF whose `mmproj` companion isn't on disk does not reject an image — it
  silently answers from the text alone. The node advertises image input only when
  Kronk reports `has_projection` for that model (check `GET /v1/kronk/models`).
  Re-pull the model if a vision model of yours is advertising text-only.
- **Kronk's authorization mode can hide the native surface.** `/v1/kronk/*` is
  Kronk's *management* API, and it requires an **admin** token under every
  `KRONK_AUTHORIZATION_MODE` except `open` — the token that authenticates
  inference is not sufficient. Losing it is a **soft** failure — chat keeps
  working and the node stays up — but models then carry no discovered source and
  the identity gate drops them. Declare `source:` on each model by hand in that
  deployment. The node logs this once at WARN.

- **Kronk cannot be made to force a tool call.** It accepts `tool_choice` in
  every form and acts on two of them: `"none"` drops the tools, and a named
  function narrows the offered tool list to that one. Neither `"required"` nor a
  named function constrains generation, so the model stays free to answer in
  prose — a client that depends on forcing a call gets a plain answer and **no
  error**, which is harder to notice than a rejection. `zs-node doctor` probes
  both forms per model and reports what it found, so trust its row over this
  paragraph if Kronk changes.

- **A reasoning model with no output cap can fail the node's startup check.**
  Before serving anything the node runs one real streaming completion to confirm
  the backend reports token counts — it cannot bill streaming work otherwise —
  and that probe deliberately sends **no `max_tokens`**, because some hosted
  models reject the field. Against a thinking model with `enable_thinking` on and
  `max_tokens: 0`, a one-word prompt can produce several hundred reasoning
  tokens, and the probe allows 60 seconds. The first request after Kronk starts
  is also by far the slowest: on a local 35B we measured roughly a twelfth of the
  warm throughput on the first pass, and the boot probe is by construction that
  first request. If the node exits with a probe timeout, cap `max_tokens` or set
  `enable_thinking: false` for that model in Kronk's `model_config.yaml` — there
  is deliberately no node-side setting for this. Check the resolved values at
  `GET /v1/kronk/models/<id>` under `model_config.sampling-parameters`.

  If the node instead exits saying the backend *returned no usage*, read the rest
  of the message: it now distinguishes a stream the backend **aborted** (it names
  Kronk's own error, and the cause is in Kronk's log — look for
  `chat-completion status=ERROR`, and note `llama-log` now defaults to silent) from a
  backend that genuinely never reports usage. Only the second is a reason to
  change backends.

- **Sampling defaults moved in Kronk 1.32.0** — `temperature` 0.8 → 1.0,
  `top_k` 40 → 20, `top_p` 0.9 → 0.95. They apply only when neither your
  `model_config.yaml` nor the model's own GGUF metadata sets them, so most models
  are unaffected — but one that relied on the old fallbacks generates
  noticeably differently after the upgrade, with no error and no release-note
  entry. Set them explicitly if the output matters.

- **Kronk 1.32.5 verifies its own native libraries, and an old
  `KRONK_LIB_VERSION` pin now stops it starting.** Kronk downloads its llama.cpp
  libraries at runtime. From 1.32.5 the build tag it asks for is baked into the
  binary along with a checksum of the digest list published for that build, and
  a file that does not match that list aborts startup instead of loading. Leave
  `KRONK_LIB_VERSION` **unset** — that is what makes the baked pin apply. Setting
  a bare build tag such as `b11017` leaves Kronk trusting whatever digests the
  download host serves beside the files, which catches a corrupted download but
  not a substituted one; and a tag from before the digest lists existed — which
  is what most pre-1.32.5 pinning advice produced — has nothing to check against
  at all, so Kronk refuses to start. If it does, clear the pin first. If that is
  not enough, delete the `libraries` directory under Kronk's base path and let it
  reinstall; your models do not need deleting.

Two more things about `KRONK_AUTHORIZATION_MODE`, which replaced the older
`KRONK_AUTH_ADMIN_ENABLED` / `KRONK_AUTH_LOCAL_ENABLED` pair in Kronk 1.30.3
(leaving the old ones set still works until you remove them):

| Mode | `/v1/models` | Inference | `/v1/kronk/*` |
|---|---|---|---|
| `open` | public | public | public |
| `management` | public | public | admin token |
| `authenticated` | any valid token | any valid token | admin token |
| `full-protected` | any valid token | token + endpoint grant | admin token |

- Under `authenticated` and `full-protected`, **`/v1/models` itself requires a
  token**, and that list is the node's upstream-liveness signal. Without a
  working `llm.openai.api_key` the node treats the backend as down: it advertises
  zero models and returns `503` for every reserve, while Kronk itself is
  perfectly healthy. Check the startup logs for a `401` (missing or invalid) or
  `403` (valid but not admin) on the discovery probe.
- Under `full-protected`, an inference token also needs the matching endpoint
  grant (`chat-completions`, `responses`). A token that passes `/v1/models` can
  still be refused for inference.

Kronk **rejects the OpenAI `stop` parameter with a 400 on `/v1/responses`** —
which is the surface this provider defaults to. As of 1.30.3 `stop` *is*
supported on `/v1/chat/completions` (a string, or up to four strings; the matched
sequence is omitted from the response). The node never sends it either way, but a
caller that does will see the difference between the two endpoints.

Kronk 1.30.4 added two more request parameters it rejects outright. The node
sends neither, so these only affect a caller that hand-rolls its own body:

- **`n` must be `1`, `null`, or omitted** — any other value is a 400 on both
  endpoints. Kronk generates one choice per request; ask for multiple samples
  with multiple requests.
- **An invalid GBNF grammar or `response_format` is now a 400** rather than
  being silently ignored. Earlier versions accepted the request and generated
  *unconstrained*, so a caller relying on that will now see a hard failure — a
  better outcome, but a new one.

A related 1.30.4 improvement: malformed-parameter errors that used to come back
as `500` are now correctly `400`. That matters because the node retries transient
5xx responses, so a deterministic client mistake no longer burns the retry budget
before failing.

**Check `max_tokens` in your `model_config.yaml` if you serve tool-using models.**
When the output cap lands in the middle of a tool call, Kronk returns no tool
calls at all and finishes with `finish_reason: "length"`. What lands in the
answer depends on your Kronk version:

- **1.30.9 and later** replace the half-written call with the single sentence
  `Response truncated before completion.` — clean, on streaming and
  non-streaming alike.
- **1.30.4 through 1.30.8** deliver the raw tool syntax as assistant text
  instead. The node strips it on non-streaming requests; on a **streaming**
  request it cannot, because those bytes have already gone out frame by frame,
  so the caller sees the protocol text, a `length` finish, and no tool result.
  Upgrading past 1.30.8 is the fix.

Either way the round produces no tool result and the caller still pays for it,
and on a streaming request the caller may also see an announced tool call whose
arguments never arrive — the node drops it rather than executing a call the
model never finished asking for. Kronk's shipped defaults cap `max_tokens` on
its `AGENT` profiles (8192 in 1.30.4, raised to 16384 in 1.31.x), which makes
the truncation reachable on requests that would otherwise run to the full
context window. Raise the cap for models that make long tool calls — the
`zs_tool_call_leak_total` metric's `void_round` disposition counts exactly these.

Kronk 1.30.3 also changed two defaults worth knowing about:

- **It now listens on loopback**, not all interfaces (`127.0.0.1:11435`, and
  `127.0.0.1:11445` for debug/metrics). If your node reaches Kronk across a
  container boundary or a LAN, set `KRONK_WEB_API_HOST=0.0.0.0:11435` explicitly
  — publishing a container port is not enough when the process is bound to the
  container's own loopback.
- **`completion_tokens` now counts reasoning, control, and buffered tool-call
  tokens** even when those bytes never appear as assistant text. Billed totals
  for reasoning and tool-calling traffic will be higher than on earlier Kronk
  versions. The node bills what the backend reports, so this is Kronk counting
  more honestly rather than a change in node behavior.

### Option 3 — Google Vertex AI

For nodes running inside GCP. Authenticates via Application Default
Credentials — no static API key.

```yaml
llm:
  provider: "vertexai"
  vertexai:
    project: "my-gcp-project"
    location: "us-central1"
    timeout: "0s"
    models:
      - id: "google/gemini-2.5-flash"
        context_window: 1048576
      - id: "google/gemini-2.5-pro"
        context_window: 2097152
```

Outside GCP, `gcloud auth application-default login` provides ADC for local
testing. Inside GCP, use the service account's identity (Cloud Run service
identity, GKE Workload Identity, GCE service account).

### Upstream health check

The node probes the LLM backend on a fixed cadence (a `GET /v1/models`
against the upstream for `openai_passthrough` / `lmstudio` / `llamacpp` /
`kronk`) so it can refuse reserves while the backend is unreachable. The probe is
a **reachability signal** — *whether* the upstream is up — not a filter
on *which* models you serve. Your `zs.models` declaration is the
authoritative catalog; discovery only enriches metadata and feeds the
`default_pricing` opt-in path.

Behavior:

- A healthy probe → `/v1/models` and `/v1/zs/details` advertise exactly
  the ids you declared under `zs.models`. With `zs.default_pricing`
  set, any additional id the upstream's `/v1/models` reports is also
  advertised (at the default rate). Reserves succeed for the same set;
  any other model returns `400 unsupported_model`.
- `failure_threshold` consecutive failed probes → the backend is marked
  **down**: `/v1/models` and `/v1/zs/details` advertise **zero models**
  and `/v1/zs/reserve` returns `503 service_unavailable` with code
  `provider_unavailable`. The proxy treats that as transient and routes
  around it. One successful probe brings the node back.
- At startup the node advertises no models until the first successful
  probe (≤ `interval`). If your backend takes a moment to come up after
  the node (common in `docker compose`), expect a brief window of
  "0 models" right after a restart.
- `provider: "local"` and `provider: "vertexai"` don't have a separate
  liveness signal here — their model list is config-derived, so the
  monitor always reports them available. (For `local`, the supervised
  `llama-server` child has its own startup gate; a mid-run crash is a
  separate concern from this probe.)

**Hiding upstream models you don't want to expose** — if your upstream
advertises models you don't intend to serve (e.g., z.ai's `/v1/models`
returns its full catalog regardless of what you actually offer), simply
don't list them in `zs.models` and leave `zs.default_pricing`
unset. Only the declared ids appear on `/v1/models` and `/v1/zs/details`.

**Advertising models the upstream's `/v1/models` doesn't list** — some
upstream providers ship incomplete `/v1/models` responses. Pricing a
model that the upstream doesn't list is fully supported: the node
advertises it and forwards the request to the upstream as-is. If the
upstream actually serves it, the request completes; if not, the
upstream's error is surfaced back to the caller and the request bills as
a failure (refund in full).

Config (always on — there is no enable flag; defaults shown):

```yaml
llm:
  health_check:
    interval: "30s"           # how often to probe the upstream
    timeout: "5s"             # per-probe deadline (must be < interval)
    failure_threshold: 2      # consecutive failures before the backend is "down"
```

Watch `zs_provider_healthy` (gauge, `1`/`0`) for reachability, and
alert on the `upstream LLM unreachable` log line — see
[Monitoring](#monitoring). `zs_provider_discovered_models` is a
diagnostic alongside it, not a serving-count signal: it's the raw
number of models the upstream's *own* listing reported on the last
probe, which can differ from what the node actually serves (an
incomplete upstream `/v1/models`, or upstream models the operator never
priced). For "how many models am I actually serving right now," watch
`zs_advertised_models` instead.

**Image backend health.** When `image_llm.provider` is configured, the
node runs a **parallel** HealthMonitor against the image backend
(ComfyUI's `/system_stats` for `provider: "comfyui"`, equivalent
endpoint for `comfyui_cloud`, or `GET /models` for
`provider: "openai_passthrough"`) on the same cadence/threshold from the
`llm.health_check` block above. The two monitors are independent — a
text backend outage does not 503 image reserves, and vice versa.
Image-side instruments mirror the text ones with an `_image_` infix:

- `zs_image_provider_healthy` — `1`/`0` gauge
- `zs_image_provider_discovered_models` — same shape as the text gauge (raw upstream count)
- `zs_image_advertised_models` — the node's actual served image-model count

When the image backend is down, image models drop from `/v1/models` and
`/v1/zs/details`, and `/v1/zs/reserve` returns `503` with
`provider_unavailable` for image-flagged models. Text models keep flowing
as long as the text backend is healthy.

### Serving reasoning models

A reasoning model surfaces its chain-of-thought so the client can show a
"Thinking…" trace and, when you advertise effort tiers, a per-request effort
selector. Two things an operator on a self-hosted backend usually has to do:

**1. Declare the reasoning capability — it is usually not auto-discovered.** Only
LM Studio and Moonshot-family passthroughs (Kimi, via their extended
`/v1/models` card — see [Moonshot / Kimi extended
discovery](#option-2--openai-compatible-passthrough)) publish a reasoning
capability. vLLM, llama.cpp, and every other `openai_passthrough` upstream
(OpenAI o-series / gpt-5 included) publish none, so without a declaration the
client shows no Reasoning badge and no effort selector, and — on a backend that
serves `/v1/responses` natively — the Responses tool loop won't replay the
model's reasoning across tool turns. (Where the node translates instead, the
reasoning is replayed either way: it rides back as `reasoning_content` on the
assistant message, which has nothing for a replay to corrupt. That covers
`provider: local`, `provider: vertexai`, and anything with
`translate_responses_to_chat: true` — including `provider: llamacpp`, where it
is the default.) It
also holds the model to the client's ordinary per-turn output-token budget — a
thinking model spends part of that budget on its chain-of-thought before the
answer, so on a hard prompt an undeclared reasoning model can burn the whole
budget thinking and return an empty, cut-off reply. Declaring the capability tells
the client to widen that budget (setting an explicit `max_output_tokens` for the
model does the same). Declare it under the model's `context`:

```yaml
zs:
  models:
    google/gemma-4-31b-it:
      context:
        reasoning:
          supported: true
          allowed_efforts: ["low", "medium", "high"]  # values vLLM maps to enable_thinking
          default_effort: "medium"
```

`allowed_efforts` is an open list — advertise whatever your runtime honors. It
merges with (config wins over) discovery, exactly like `context.input_modalities`.

**2. Make sure thinking is actually requested.** A gemma-style chat template
starts with thinking **off** and only emits a trace when the request carries a
reasoning effort — with **no** reasoning knob at all, the model produces no trace
by design. vLLM 0.25+ turns the template's `enable_thinking` on itself whenever it
receives an effort other than `"none"`, on **both** API surfaces: the Responses
`reasoning.effort` and the Chat `reasoning_effort` (verified in vLLM's
`responses/protocol.py` and `chat_completion/protocol.py`). The client's effort
reaches vLLM either way — straight through on a native-Responses backend, or via
the node's `reasoning.effort → reasoning_effort` mapping when the node translates
Responses onto Chat Completions. So **advertising effort tiers (step 1) is what
makes the client's toggle turn thinking on — no server-side change needed.** (The
gemma4 template treats effort as a boolean gate, so low/medium/high all enable
thinking equally; a real reasoning model differentiates them.)

Only if that isn't enough — a vLLM older than 0.25 that doesn't map
`reasoning_effort`, or a template with a non-standard kwarg name — enable it
server-side with vLLM's `--default-chat-template-kwargs '{"enable_thinking": true}'`.
That makes thinking always-on rather than per-request, but it's the standard vLLM
knob and needs no node config.

**Field-name coverage.** You don't need to configure anything for the field name:
the node reads both `reasoning` (vLLM's current field — it renamed
`reasoning_content` → `reasoning`) and `reasoning_content` (older vLLM / SGLang /
DeepSeek) automatically, streaming and non-streaming, and normalizes them into the
client's reasoning trace.

### Image-only operator mode

An operator who runs **only** image generation — no text inference —
just omits the `llm:` block entirely. When `image_llm.provider` is set
and the `llm:` block is absent, the node auto-detects image-only mode:

```yaml
image_llm:
  provider: "comfyui"
  comfyui:
    base_url: "http://127.0.0.1:8000"

zs:
  models:
    sdxl-base:
      pricing: {input_rate: 0, output_rate: 0.5}
      image:
        backend: "comfyui"
        image_rate: 0.05     # $0.05 per 1024²-standard image (size-aware)
        max_n: 4
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui: {template_internal: "zimage"}   # a bundled built-in; see "Export
                                                # the workflow template" for the
                                                # full list and template_path
```

The explicit form (`llm.provider: ""`) is also accepted for operators
who prefer to spell out the intent — it's equivalent.

Note there is **no `source` field** on `sdxl-base` above: image models are
**exempt from the [provenance gate](#model-identity-provenance-gate)**. A
generation workflow maps to no single HuggingFace repo, so an `image:`-flagged
model is never dropped for lacking a `source`. Declare one (e.g.
`source: "hf:stabilityai/stable-diffusion-xl-base-1.0"`) only if the checkpoint
*is* on HF and you want cross-operator grouping — it stays optional.

Effects:

- `POST /v1/chat/completions` and `POST /v1/responses` return
  `404 text_inference_not_supported`.
- `POST /v1/images/generations` is served normally.
- `/v1/models` and `/v1/zs/details` advertise only the configured
  image models.
- Per-backend health gating still applies — if ComfyUI goes down, image
  models drop and reserves 503.
- The validator refuses misconfigurations at startup:
  1. Image-only mode with no image model declared in `zs.models`
     (the node would serve nothing).
  2. Image-only mode with a text model declared (a `zs.models[]`
     entry lacking an `image:` block) — that model would be unservable.
  3. The reverse pre-existing rule (`image_llm.provider: ""` with an
     image-flagged model declared) also still applies.

Env-only setup also works: leave `llm:` out of YAML and set
`NODE_LLM_COMFYUI_*` / `NODE_LLM_PROVIDER=""` — the inference rule
runs against the post-env state.

### Relay-only operator mode

An operator who wants to run a node purely as a **transport-privacy
relay** — forwarding inference traffic to other operators on clients'
behalf (SPEC.md § 3f) without serving any inference itself — sets
`zs.relay_only: true` and configures **no** inference backend:

```yaml
algod:
  network: "mainnet"

zs:
  operator_id: 7
  escrow_app_id: 12345
  relay_only: true
  # no llm:, no image_llm:, no models
```

Unlike image-only mode (where omitting `llm:` is enough), relay-only is
**not** auto-detected — a config with both backends empty is otherwise
treated as a misconfiguration and rejected so a forgotten provider can't
silently become a node that serves nothing. The `relay_only: true` flag
(or `NODE_ZS_RELAY_ONLY=true`) is the explicit opt-in.

Effects:

- `POST /v1/chat/completions`, `POST /v1/responses`,
  `POST /v1/images/generations`, and `POST /v1/images/edits` all return
  `404 ..._not_supported`.
- `POST /v1/zs/relay` is served — the node forwards inner requests to
  the target operator resolved from its on-chain directory.
- `/v1/models` and `/v1/zs/details` advertise zero models; the
  discovery GETs and `/healthz` / `/livez` / `/metrics` keep working.
- The node still loads its operator record from chain and **verifies it
  holds the configured operator's signing key** (a relay can't
  impersonate another operator), but the settlement driver, the ALGO/USD
  oracle, and the built-in tool loop are all skipped — a relay never
  serves a prompt, so it never settles.
- The owner-USDC-opt-in precheck is skipped — a relay receives no payouts.
  The signing-address **ALGO-balance** check is also skipped by default,
  **but is still enforced when `tls.mode: acme` or `tls.ip_sync.enabled`
  is set**: those submit on-chain txns (DNS-01 challenges, `u.dns` /
  `baseUrl` updates) signed and fee-paid by the signing address, so a
  relay running them still needs the signing address funded with ≥ 1 ALGO.
- A non-zero `zs.escrow_app_id` is **required** (the relay directory
  and the operator-record load both read the ZeroSignalEscrow contract).
- The validator rejects relay-only combined with any `llm.provider`,
  `image_llm.provider`, or declared `zs.models[]` entry.

### Relay SSRF guard (`zs.allow_private_relay_targets`)

Every node is a relay, and the `/v1/zs/relay` route forwards to whatever
`base_url` an on-chain operator record carries. To stop a malicious operator
from registering a private `base_url` (e.g. `http://127.0.0.1:…` or an RFC1918
address) and turning your relay into a prober against your own LAN, the relay's
forwarding client **refuses by default to dial any target that resolves to a
private / loopback / link-local / CGNAT / ULA address**. A blocked forward fails
as `relay_upstream_unreachable`; the guard inspects the actually-dialed IP, so it
also catches a hostname that resolves into private space.

```yaml
zs:
  allow_private_relay_targets: false   # default; set true ONLY for localnet/dev
```

Set `allow_private_relay_targets: true` (or `NODE_ZS_ALLOW_PRIVATE_RELAY_TARGETS=true`)
**only** on localnet / local dev, where operators legitimately run on
`127.0.0.1` / `10.x`. Never enable it in production. (The proxy has the matching
`zs.allow_private_operators` knob, and the web client has
`VITE_ZS_ALLOW_LOCALHOST`.)

## Image generation

Optional. When configured, the node serves
`POST /v1/images/generations` and `POST /v1/images/edits`
(OpenAI-compatible body shape). Two backend families are supported via
`image_llm.provider`: **ComfyUI** (self-hosted or Comfy Cloud — the bulk
of this section), which renders through operator-authored workflow
templates; and **`openai_passthrough`**, which forwards to a hosted
OpenAI-compatible image API such as xAI (see the dedicated subsection
below). When not configured, the routes return `404
image_generation_not_supported` and the rest of the node behaves as
before. The chat / responses LLM and the image backend are independent
— pick any combination.

> **Image work is priced directly in microUSDC with `image_rate`.** One
> image bills `image_rate × factor(size, quality)` — exact, **size-aware**
> (a 2048² image costs ~4× a 1024² one), and tagged `Images` on the receipt.
> `image_rate` is the only basis and is required on every served image surface.
> See "How billing works" below (and, for the wire-level pricing model, the
> [protocol spec](https://github.com/TxnLab/zerosignal/blob/main/SPEC.md) "Dedicated image route" /
> "In-loop image tools" sections).

### Output format (PNG / WebP / JPEG)

Images default to **PNG**. Callers may request a different encoding with an
`output_format` field — `png`, `webp`, or `jpeg` — on
`POST /v1/images/generations`, `POST /v1/images/edits` (a form field), and the
built-in `zs_image_generation` / `zs_image_edit` chat tools. `webp` is
typically ~2–4× smaller at similar quality, so it's a good default for chat.

To produce WebP/JPEG the node asks ComfyUI to re-encode the output on the fly
(the standard `/view?preview=<format>` path); stock ComfyUI supports this, so
no workflow change is needed. If your ComfyUI build ignores the request and
returns PNG anyway, the node detects that and labels the image correctly — the
feature degrades, it never breaks. An unrecognized `output_format` falls back
to PNG.

WebP is also accepted as an **input** to `/v1/images/edits` (the source
image): its dimensions are read automatically, so a WebP edit needs no explicit
`size`.

### Install ComfyUI

Operator-side, not packaged with the node. Recommended install:

```bash
# Linux + NVIDIA / Apple Silicon: a venv keeps ComfyUI's deps off your system Python
git clone https://github.com/comfyanonymous/ComfyUI ~/ComfyUI
cd ~/ComfyUI
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Drop your SDXL base checkpoint into models/checkpoints/
# (sd_xl_base_1.0.safetensors from HuggingFace, ~6.5 GB)
```

Per-platform notes:

- **Linux + NVIDIA**: needs CUDA 12.x and 8+ GB VRAM for SDXL, 16+ GB
  for flux-schnell.
- **macOS Apple Silicon**: uses MPS automatically; 16+ GB unified memory
  for SDXL, 32+ GB for flux-schnell-q4.
- **Linux + AMD**: install with the ROCm extras and use a ROCm 6.x
  kernel; SDXL works, flux is hit-or-miss.

Run ComfyUI bound to loopback (the node talks to it locally):

```bash
python main.py --listen 127.0.0.1 --port 8000
```

For a steady-state install put it under systemd / launchd so the node
and ComfyUI restart together.

### Hosted alternative: Comfy Cloud

If you'd rather not run GPUs yourself, the node can target
[Comfy Cloud](https://cloud.comfy.org) — the hosted ComfyUI service
from Comfy Org. Same workflow JSON, same WebSocket event protocol;
the differences live in `image_llm.provider` config and auth:

- An API key sent on every HTTP call (`X-API-Key`) and appended to
  the WebSocket handshake (`&token=...`). The key is sourced from
  `NODE_LLM_COMFYUI_CLOUD_API_KEY` — never put it in YAML.
- Per-subscription tier concurrent-job caps (Standard tier has no
  API access; Creator 3, Pro 5, Enterprise custom). The node
  enforces this via the existing per-model `max_active_tickets` —
  set it to match your tier so the ticket store admits no more
  in-flight reserves than the cloud will accept.
- Signed-URL outputs: the cloud's `/api/view` 302s to a short-lived
  signed URL on third-party storage. The node follows the redirect,
  fetches the bytes, base64-encodes them into the response — the
  signed URL never reaches the client. `X-API-Key` is stripped on
  cross-host redirects so the operator's key isn't leaked to the
  CDN.

Mint an API key at [platform.comfy.org](https://platform.comfy.org)
(visible once on creation; rotate via the same dashboard). Then jump
to "Configure the node" below.

### Hosted alternative: xAI / OpenAI-compatible image API (`openai_passthrough`)

If you'd rather serve a hosted image model over the standard OpenAI image
API instead of running (or renting) ComfyUI, set
`image_llm.provider: openai_passthrough`. The node then forwards
`POST /v1/images/generations` and `POST /v1/images/edits` to the
upstream — there are **no workflow templates and no sampler defaults**. xAI's
`grok-imagine-image-quality` is the reference target, but any OpenAI-compatible
image endpoint works. For a generic OpenAI-compatible upstream the request goes
through as-is; for a **detected xAI `base_url`** the node reshapes it to xAI's
image API (see the xAI bullet below), since xAI's image API has diverged from
OpenAI's.

```yaml
image_llm:
  provider: openai_passthrough
  openai:
    # The API ROOT — /images/generations and /images/edits are appended.
    base_url: "https://api.x.ai/v1"
    api_key: ""   # prefer NODE_IMAGE_LLM_OPENAI_API_KEY (it overrides this)

zs:
  models:
    "grok-imagine-image-quality":
      image:
        backend: "openai_passthrough"
        # image_rate is USD per 1024²-STANDARD image. A 2k image is billed ×4
        # (area) and quality:high another ×4 — see "Capping size & quality".
        image_rate: 0.021         # → a 2k-standard image costs ~$0.084
        image_edit_rate: 0.021    # omit to not serve /v1/images/edits
        default_size: "2048x2048" # fill in when the caller omits size → renders 2k
        max_size: "2048x2048"     # clamp DOWN; caller can't exceed (or be billed past) 2k
        max_quality: "medium"     # standard tier; blocks the pointless ×4 (xAI ignores quality)
        # max_n: 4                # optional per-request image cap (0/absent = none)
```

Key differences from the ComfyUI backends:

- **The API key** works exactly like the text `llm.openai.api_key`: set it in
  `image_llm.openai.api_key`, or (preferred) export `NODE_IMAGE_LLM_OPENAI_API_KEY`,
  which overrides the file. It is independent of the text `NODE_LLM_OPENAI_API_KEY`,
  so you can point text and image at different upstreams (or the same one with
  separate keys).
- **No templates or ComfyUI `defaults:`** — those (`width`/`height`/`steps`/`cfg`)
  are ComfyUI sampler concepts and do nothing on this route. A model serves
  generation when `image_rate` is set and edits when `image_edit_rate` is set;
  declare at least one.
- **Capping size & quality (fair pricing).** `image_rate` prices a **1024²-standard**
  image, and the charge scales with **area × quality** — a 2k image is **×4**,
  `quality: high` another **×4**. To stop a caller paying for a bigger/higher image
  than you serve, the `image:` block takes four optional knobs (mirroring the
  in-chat tool's caps). A request resolves through them in this order:

  1. `default_size` / `default_quality` fill in an omitted value;
  2. an aspect-ratio size (`16:9`) is resolved to concrete pixels covering
     `default_size`'s area — otherwise it would price at the 1024² reference
     while your backend renders a full-size image;
  3. `default_size` acts as a **floor**: a caller asking for *less* is raised to
     it (by area, keeping their aspect ratio). Your default is the tier you
     serve, not a number a caller may undercut;
  4. `max_size` / `max_quality` clamp the request **down**.

  The reserve resolves the same knobs, so the escrowed ceiling covers the
  charge: a caller who omits `size` reserves *and* pays at your `default_size`
  (a 2k default is ×4 the `image_rate` you quoted), and one who asks above
  `max_size` reserves *and* pays at the cap.

  **The final charge is measured off the image you actually deliver**, shrunk to
  `max_size`'s area if it overshoots — not the size resolved above. That keeps
  the price honest when a backend ignores the size it was handed or renders
  coarse tiers (see the xAI notes below); it can only ever bill *less* than the
  ceiling reserved for it. Measurement covers **size only** — `quality` is a
  request parameter with no observable trace in the returned image, so
  `max_quality` remains the only bound on it.

  If your backend renders more pixels than the request was priced for, the node
  bills the reserved amount and **you absorb the difference**, logging a WARN
  with the delivered dimensions. Seeing that on every request means your
  `default_size`/`max_size` don't describe what your backend actually produces.

  For xAI, which renders only its `1k`/`2k` tiers, set `default_size: "2048x2048"`,
  `max_size: "2048x2048"`, `max_quality: "medium"` and price `image_rate` at your
  intended 2k price **÷ 4**. The `max_quality` cap is still load-bearing here:
  measurement covers **size only**, so a caller sending `quality: "high"` is
  billed ×4 for a parameter xAI discards unless you cap it. Unset ⇒ no default,
  no floor and no cap (the caller's request is billed and forwarded as-is — the
  right choice for a ComfyUI backend that renders arbitrary sizes). Sizes accept
  `WxH` / `W:H` / `Nk`.

  Pricing **displays** correctly under this scheme: `/v1/zs/details` keeps
  `image_rate` as the per-1024²-standard base (reserve sizing and cross-operator
  price ordering key off it) and advertises two display companions alongside it —
  `image_default_micro_usdc`, the price a caller who sends no size actually pays,
  and `image_cap_micro_usdc`, the ceiling your `max_size`/`max_quality` impose.
  A client shows the default as the headline and a range up to the cap, so
  pinning `default_size == max_size` reads as one honest price rather than the
  ÷4 unit rate. Both are omitted when you set none of these knobs (the base is
  then the whole story), and `image_cap_micro_usdc` is omitted whenever you set
  no cap at all — an uncapped route has no ceiling, since the caller picks the
  size.
- **Response format** is forced to `b64_json` on the way out (the node hosts no
  URLs); an upstream that returns a URL instead is rejected (the node won't
  fetch an upstream-controlled URL). A compliant OpenAI-compatible image API
  honors `b64_json`, so this never happens in practice.
- **Transient upstream errors are retried.** A `429`/`5xx` (or a pre-response
  transport error) is retried in place with bounded backoff (honoring
  `Retry-After`); the request body is re-sent from the start. Non-transient
  errors are forwarded to the client verbatim.
- **xAI request shaping is automatic.** When `base_url` resolves to xAI, the
  node rebuilds requests to match xAI's image API (which is not OpenAI-shaped):
  edits are sent as `application/json` with the source image as a data-URI
  object (xAI rejects the OpenAI multipart edit form); the OpenAI-only
  `size`/`quality`/`style`/`output_format` params are dropped (xAI returns
  `400 Argument not supported: size` otherwise) and a requested `size` is
  translated into xAI's `aspect_ratio` + `resolution` — on **both** the
  generation and edit routes. An edit `mask` has no xAI analog and is dropped.
  This is inferred from the URL — there is no config knob, matching the ZDR
  gate below.
    - **Sizing / fair pricing:** xAI renders only at its `1k`/`2k` resolution
      tiers, and **an omitted `resolution` renders `1k`** — it does *not* follow
      the source image on an edit. Because `image_rate` is priced per
      **1024²-standard** image, a 2k square is billed **×4** (area). Pin the
      tier with the size/quality knobs below (see "Capping size & quality").
    - The tiers are **not area-preserving across aspect ratios**: measured
      against `grok-imagine-image-quality`, `1:1` at `2k` is 2048×2048 (×4.00)
      while `16:9` at `2k` is 2816×1584 (×4.25) and `16:9` with no resolution
      is 1280×720 (×0.88). You do not need to account for this — the node
      **bills the dimensions of the image it actually receives**, clamped to
      your `max_size`, so the charge tracks delivery whatever the backend does.
      A backend that over-delivers past `max_size` is billed at the cap and
      logs a warning that your `default_size`/`max_size` don't match its tiers.
- **xAI zero-data-retention is mandatory and automatic.** When `base_url`
  resolves to xAI (`api.x.ai`), the node requires the upstream to confirm
  zero data retention via the `x-zero-data-retention: true` response header on
  every image response — `store: false` alone does **not** provide this on
  xAI. There is no config knob to disable it. Enable org-level ZDR in the xAI
  console (Team Settings), or the node refuses each image request with
  `403 zero_data_retention_required`. ZDR is an **account-wide** xAI setting, so
  if you also run an xAI text backend, its startup probe already fail-boots a
  non-ZDR account; the image path has no separate startup probe (it would cost a
  real image every boot) and relies on this per-request guard.
- **Watermarked output is refused too.** An image response carrying
  `x-watermark: true` is refused with `watermarked_output_refused` at no
  charge, as on the text route. xAI documents watermarking for text output only,
  so this applies to images only if xAI starts reporting it.

The fastest way to generate this config is the [`init` wizard](#quick-start-zs-node-init):
point it at `https://api.x.ai/v1` and it classifies each model by its
`output_modalities` — image-output models become `image_llm` entries (priced
from `image_price` when the upstream advertises it, otherwise it asks you for a
rate), text models become the chat catalog, and models whose output the node
can't serve (e.g. video) are excluded quietly. It then offers to wire the
discovered image models into your tool-capable chat models as built-in
generation/edit tools (`image_tools`), so a chat model can produce images inline.

### Export the workflow template

The node speaks ComfyUI's bespoke graph API through a workflow JSON
the operator authors. In the ComfyUI UI:

1. Settings → "Enable Dev mode Options" (toggle on).
2. Build the workflow you want to serve (load a checkpoint, sampler,
   text encode, latent, save image — the standard SDXL graph works).
3. Click "Save (API Format)" to download the JSON.

Edit the saved JSON to insert Go `text/template` placeholders for the
fields the node will fill at request time:

| Placeholder | Where it goes | Source |
|---|---|---|
| `{{ .Prompt \| toJSON }}` | positive CLIPTextEncode `text` | request `prompt` |
| `{{ .NegPrompt \| toJSON }}` | negative CLIPTextEncode `text` | request `negative_prompt` (extension) |
| `{{ .Width }}` / `{{ .Height }}` | EmptyLatentImage `width` / `height` | parsed from request `size` |
| `{{ .BatchSize }}` | EmptyLatentImage `batch_size` | request `n` |
| `{{ .Seed }}` | KSampler `seed` | request `seed` or random |
| `{{ .Steps }}` | KSampler `steps` | per-model default |
| `{{ .CFG }}` | KSampler `cfg` | per-model default |
| `{{ .Checkpoint \| toJSON }}` | CheckpointLoaderSimple `ckpt_name` | per-model default (set in config; the `\| toJSON` filter handles filenames with spaces / unicode) |
| `{{ .InputImageName \| toJSON }}` | LoadImage `image` (edit workflow only) | filename returned by ComfyUI after the node uploads the request's `image` part — empty on the gen path |
| `{{ .MaskImageName \| toJSON }}` | LoadImage `image` for a mask node (edit workflow only) | same as InputImageName but for the optional `mask` part; empty when no mask was supplied |

The node ships these built-in workflows embedded in the binary:

- `zimage` / `comfy_zimage` — text-to-image (z-image-turbo, hardcoded
  UNET / CLIP / VAE),
- `flux2_edit` — image-to-image / inpainting on **Flux2** (Flux2-dev
  fp8mixed + Mistral-3-small CLIP), used by `/v1/images/edits`,
- `hidream_edit` — image-to-image on **HiDream-E1** (HiDream-e1 1.1
  bf16 + dual-CLIP), an alternative edit backbone with a smaller VRAM
  footprint than Flux2.

Reference them with `template_internal:` / `edit_template_internal:`
(no file copy needed). **The name is matched exactly — bare, with no `.json`
suffix and no aliasing** (`template_internal: zimage` resolves `zimage.json`),
so a name outside that list is a startup failure rather than a fallback. Adding
a `*.json` under the builtin directory is the only registration a new built-in
needs, so trust `builtin.Names()` over this list if the two ever disagree.
Sources live under
[`node/internal/llm/comfyui/builtin/`](../internal/llm/comfyui/builtin/)
for inspection — all four built-ins hardcode their UNET / CLIP / VAE
filenames so they do not use `{{ .Checkpoint }}`. Drop your own
API-format workflow on disk and point `template_path:` /
`edit_template_path:` at it if you need a different model. Templates
built around `CheckpointLoaderSimple` should keep the
`{{ .Checkpoint | toJSON }}` placeholder and let the operator set the
checkpoint filename in config.

The two edit built-ins differ in which knobs they expose to
`defaults`: `flux2_edit` substitutes `.CFG`, `.Steps`, and `.BatchSize`
(plus the standard `.Prompt` / `.Seed` / `.InputImageName`);
`hidream_edit` substitutes only `.Prompt` / `.Seed` /
`.InputImageName` / `.Steps` (no CFG, no BatchSize — the workflow
runs `denoise: 1.0` on a `BasicScheduler "simple"` with batch_size
1). Both derive output dimensions from the uploaded image via
`GetImageSize`, so `defaults.width` / `defaults.height` are unused.

Each per-model `comfyui` (or `comfyui_cloud`) block must set exactly
one of `template_internal` or `template_path` for the generation
workflow. Edit workflows are optional; at most one of
`edit_template_internal` or `edit_template_path` may be set, and when
either is, `image.image_edit_rate` must also be set.

### Configure the node

Two blocks: a top-level `image_llm:` selecting the backend, and a
per-model `image:` block declaring which models you serve as
image-gen targets.

```yaml
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
    # Optional. Absolute path to the ComfyUI base directory (the one
    # containing input/, output/, temp/). Set it when the node can write
    # to that directory — i.e. ComfyUI runs on this host or shares a
    # volume — and the node will delete the input/output images it
    # generates after each request. Leave unset to manage cleanup
    # yourself (see "Disk cleanup" below); ComfyUI exposes no API the
    # node could use instead. Overridable with
    # NODE_IMAGE_LLM_COMFYUI_DATA_DIR.
    data_dir: "/home/comfy/ComfyUI"

zs:
  default_pricing:
    input_rate: 0.30
    output_rate: 1.20
  models:
    # Existing chat model entries continue to work — image is optional.
    gpt-4o-mini: {}

    # Image model: declare alongside chat models. No `pricing:` block — an
    # image model produces no tokens and is priced entirely by image_rate.
    sdxl-base:
      # expires_after is the signed Ticket.ExpiresAt — the contract's
      # "all settlement done by this time" deadline that gates
      # refund_inactive. Image generation takes much longer than the
      # 5m zs.default_expires_after, so an image-gen model needs
      # an explicit larger value here or the operator's settle txn
      # will race the payer's refund. Pad for queueing + the
      # settlement driver's lapse-grace buffer (default 5min).
      #   - SDXL on a real GPU: 10-15m is comfortable
      #   - flux-dev / heavier: 20-30m
      # This is INDEPENDENT of zs.ticket_ttl (the open-call window
      # — how long the client has to submit a request after reserve).
      # ticket_ttl stays at the global 5s default; only the signed
      # expiry stretches per-model.
      expires_after: 15m
      image:
        backend: comfyui
        image_rate: 0.05     # $0.05 per 1024²-standard image; scaled by size/quality (see "How billing works")
        max_n: 4             # 0 = no clamp; clients can request up to this many images per call
        defaults:
          width:  1024
          height: 1024
          steps:  20
          cfg:    7.0
          # checkpoint is the .safetensors / .ckpt filename in
          # <comfyui>/models/checkpoints/. Templates built around
          # CheckpointLoaderSimple read it via
          # {{ .Checkpoint | toJSON }} so you only set it here;
          # templates that hardcode UNET / CLIP / VAE filenames (like
          # the bundled `zimage` built-in) ignore it.
          checkpoint: "sd_xl_base_1.0.safetensors"
        comfyui:
          # Either reference a built-in workflow embedded in the node binary:
          #   template_internal: "zimage"
          # ...or supply your own API-format workflow on disk:
          template_path: "~/.config/zs-node/templates/sdxl.json"
```

#### Optional: image-to-image edits

To also serve `POST /v1/images/edits` (OpenAI-shaped: `multipart/form-data`
with binary `image`, optional `mask`, and the usual `model` / `prompt`
/ `n` / `size` form fields), declare a second template + sibling
`image_edit_rate` on the same model id:

```yaml
zs:
  models:
    flux2:
      expires_after: 15m
      image:
        backend: comfyui
        image_rate:      0.05  # /v1/images/generations  (text → image)
        image_edit_rate: 0.10  # /v1/images/edits        (image → image)
        max_n: 4
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui:
          template_internal:      zimage
          edit_template_internal: flux2_edit   # or: hidream_edit
```

The model id stays single (`flux2`); the request route picks the
workflow. Edit requests bill at `image_edit_rate`, which is typically
higher because image-to-image encodes the input image through the VAE
before sampling. Set each rate to the per-1024²-standard cost profile
your GPU + workflow imply; both scale with the request's `size`/`quality`
(see "How billing works" below).

**Per-render defaults for the `flux2_edit` built-in** (Flux2 image-to-image):

| `defaults` knob | Where it lands in `flux2_edit.json` | Notes |
|---|---|---|
| `width`, `height` | Derived from the uploaded image via `GetImageSize` (`68:72`) — the operator-declared defaults are **ignored** for this built-in. | Edit output dimensions follow the input. |
| `steps` | `PrimitiveInt` node `68:91` (the lora-off / full-quality branch of the `Switch(steps)` selector). | The lora-on Turbo branch (`68:90`) stays hardcoded at 8. |
| `cfg` | `FluxGuidance` node `68:26` (`guidance`). Flux2's guidance value is the conceptual analog of KSampler's `cfg` but lives on a different scale — sensible values are roughly **3–5**, not 7–9. | Setting `cfg: 7` for `flux2_edit` will overshoot guidance and degrade output. |
| `checkpoint` | Not used — UNET/CLIP/VAE filenames are hardcoded in the workflow (`flux2_dev_fp8mixed`, `mistral_3_small_flux2_bf16`, `full_encoder_small_decoder`). | Drop in a custom `edit_template_path` to swap models. |

**Per-render defaults for the `hidream_edit` built-in** (HiDream-E1 image-to-image):

| `defaults` knob | Where it lands in `hidream_edit.json` | Notes |
|---|---|---|
| `width`, `height` | Derived from the uploaded image; defaults ignored. | Edit output dimensions follow the input. |
| `steps` | `BasicScheduler` node `49` (`steps`), `denoise` fixed at `1.0`. | Typical: 20–28 steps. |
| `cfg` | Not used — the workflow uses a single `BasicGuider` with no separate guidance knob templated. | If you need to tune guidance, fork the workflow and use `edit_template_path`. |
| `checkpoint` | Not used — UNET/CLIP/VAE filenames are hardcoded (`hidream_e1_1_bf16`, dual `clip_g_hidream` + `clip_l_hidream`, `ae.safetensors`). | Same custom-workflow escape as Flux2. |

For chat-model `zimage`-style KSampler workflows, `defaults.cfg` keeps
its conventional KSampler meaning (5–9). When you serve both a gen and
an edit template on the **same model id** and the two need different
sampler settings, use `edit_defaults` (sibling of `defaults`) to override
per-template:

```yaml
zs:
  models:
    flux2:
      image:
        backend: comfyui
        image_rate:      0.05
        image_edit_rate: 0.10
        defaults:      {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        edit_defaults: {steps: 28, cfg: 3.0}   # gen keeps cfg 7.0, edit uses 3.0
        comfyui:
          template_internal:      zimage
          edit_template_internal: flux2_edit
```

Any field left at zero on `edit_defaults` inherits from `defaults`
verbatim (so `width`/`height` typically stay zero — edit templates
derive output dimensions from the uploaded input image). Negative
values are rejected at startup.

#### Edit-only models

You may declare a model that serves **only** `/v1/images/edits` by
omitting the generation template (and its `image_rate`) entirely.
The model advertises `input_modalities: [text, image]` and
`output_modalities: [image]`, with `image_rate` left unset —
the proxy will skip this operator for `/v1/images/generations` and
route only edit requests here.

```yaml
zs:
  models:
    hidream-edit:
      expires_after: 15m
      image:
        backend: comfyui
        image_edit_rate: 0.10          # gen-side image_rate omitted
        max_n: 2
        edit_defaults: {steps: 28, cfg: 3.0}
        comfyui:
          edit_template_internal: hidream_edit
```

Edit-only models do **not** need a `defaults` block — the edit path
reads steps/cfg from `edit_defaults` (zero inherits from `defaults`,
which is fine to leave unset here since there's no gen path to feed).
Width/height aren't required either, since edit templates derive output
dimensions from the uploaded input image. If you prefer the symmetry of
setting both blocks, that still works — the validator only requires
that the effective edit-path steps and cfg are `> 0`.

Startup rejects the mirror-image mistake loudly: setting `image_rate`
with no generation template (or `image_edit_rate` with no edit
template) is a no-op declaration the validator refuses so the operator
finds out at boot rather than on the first 503.

What the node does on an edit request:

1. Parse the multipart body for `image`, `mask` (optional), `model`,
   `prompt`, `n`, `size`, etc.
2. POST the input image bytes to ComfyUI's `/upload/image` and capture
   the assigned filename (and asset UUID when ComfyUI returns one —
   Comfy Cloud always does, self-hosted does not).
3. Render the edit template with the uploaded filename substituted
   into `.InputImageName` (and `.MaskImageName` when a mask is
   present), then submit `/prompt` exactly like the gen path.
4. After completion, the node cleans up the files it created. On
   **Comfy Cloud** that's a best-effort `DELETE /api/assets/{id}` on the
   input/mask/output UUIDs. On **self-hosted** ComfyUI there is no such
   API, so cleanup is the shared-filesystem unlink described under "Disk
   cleanup" below — enabled by setting `image_llm.comfyui.data_dir`.

To disable edits for a given model, just leave the `edit_*` fields
unset. Clients that POST to `/v1/images/edits` for that model id get a
400 `image_edit_not_supported`. Discovery (`/v1/zs/details`) flips
`input_modalities` from `[text]` to `[text, image]` only when the edit
template + `image_edit_rate` are both declared, so SDKs that auto-detect
from modalities won't try the edits route against a gen-only model.

#### Image tools on `/v1/responses` (let a chat model generate/edit inline)

Beyond the dedicated `/v1/images/*` routes, you can let a **chat** model
call image generation/editing as built-in tools mid-conversation, so a
multi-turn "draw a cat, now put a hat on it" runs inside one
`/v1/responses` request. Declare an `image_tools` block on the *chat*
model (not the image model) naming a configured image-route model to
dispatch into.

Each produced image bills `image_rate × factor(size, quality)` in
microUSDC, on top of the chat tokens — the same size-aware basis as the
dedicated route, but for the in-loop tools:

```yaml
zs:
  models:
    sdxl:                      # image-route model the tools dispatch into
      pricing: { input_rate: 0, output_rate: 0 }
      image:
        backend: comfyui
        image_rate:      0.05
        image_edit_rate: 0.10
        defaults: { width: 1024, height: 1024, steps: 20, cfg: 7.0 }
        comfyui:
          template_internal:      zimage
          edit_template_internal: flux2_edit
    gpt-4o:                    # chat model that OFFERS the tools
      pricing: { input_rate: 2.5, output_rate: 10.0 }
      image_tools:
        generation:
          enabled: true
          model: sdxl            # must be a configured image model with a gen template
          image_rate:  0.05      # $0.05 for a 1024²-standard tool image
          max_size:    1024x1024 # cap (default 1024x1024) — see below
          max_quality: medium    # cap (default medium)
          default_size: 1024x1024   # fill in when the model omits size (optional)
          default_quality: medium   # fill in when the model omits quality (optional)
          max_n: 4               # per-call ceiling (defense-in-depth)
        edit:
          enabled: true
          model: sdxl            # the referenced model must have an edit template
          image_rate:  0.10
          max_size:    1024x1024
          default_size: 1024x1024   # edit has no quality knob (standard tier)
```

- **The model picks `size`/`quality` mid-loop**, so a cap is load-bearing:
  the node **clamps** the model's choice down to `max_size`/`max_quality`
  (the request still succeeds — it just renders at the cap) and reserves
  `max_n × image_rate × factor(max_size, max_quality)`. The charge is then
  **measured off the images actually produced** (clamped to `max_size`), so it
  can never exceed what was reserved, and a smaller image bills less.
- `max_size`/`max_quality` **default to `1024x1024` / `medium`** when unset
  (a cap always resolves to at least the 1024²-standard reference). The
  area + quality scaling is identical to the dedicated route — see
  "How billing works" below.
- `default_size`/`default_quality` (optional) fill in the value when the
  model **omits** it, and `default_size` additionally acts as a **floor**: a
  model asking for something smaller is raised to it (by area, keeping its
  aspect ratio), and a bare aspect ratio like `16:9` is resolved to pixels at
  that same area. Without the floor, a model could ask for `1024x1024` against
  a 2k-pinned tool and pay ¼ for an image the backend renders at 2k anyway.
  These are the same knobs the dedicated route has, resolved by the same code.
  Use them to pin a tool to a tier (e.g. `default_size` + `max_size` =
  `2048x2048` for an xAI tool that should always render 2k; set `image_rate` to
  your 2k price ÷ 4 since a 2k image is billed ×4). Unset ⇒ no floor and no
  ratio resolution; the model's choice (or the backend default) stands.
  Setting a default also fixes what clients **display**: the advertised
  `image_tool_base_micro_usdc` is the price of an image at your default
  (clamped to the cap), so a pinned tool shows one honest price instead of a
  range starting at the ÷4 unit rate. Reserve sizing is unaffected — it still
  uses the cap.
- **`max_quality`/`default_quality` do nothing on an `edit` tool** —
  `zs_image_edit` exposes no quality argument and always renders the standard
  tier. Startup logs a WARN if you set them. They do not affect reserve sizing.
- **`max_n: 0` (or absent) inherits the referenced image model's `max_n`**, as
  documented — if that is also 0, there is no per-call clamp.
- A tool `image_rate` is **required and must be > 0** (no free-rate tools).

Notes:

- A model id is either a chat model (may carry `image_tools`) or an
  image-route model (carries `image:`) — never both. Startup rejects a
  model that declares both, an enabled `image_tools` tool with no
  `image_rate` (or a non-positive one), or a referenced model that doesn't
  serve the matching surface (gen vs edit).
- Billing composes the image cost with the chat tokens on **one** signed
  receipt: the chat tokens bill at the chat model's `output_rate`, and each
  produced image bills `image_rate × factor(size, quality)` on top (detailed
  just above). On the receipt the chat output stays `Tokens` and the images
  are tagged `Images`.
- Clients opt in **per request** by sending a `tool_budgets` object
  (`{"zs_image_generation":{"max_n":N}}`); omitted ⇒ the tool can't
  produce an image even if listed in `tools[]`. The proxy sizes the
  reserve from the budget; the node enforces it across the tool loop and
  returns a graceful error when exhausted (the request still completes).
- The produced image always reaches the **client** (as a
  `zs_image_generation_call` / `zs_image_edit_call` marker item
  carrying the base64), so generation works on any chat model. Whether it's
  also fed back to the **model** (as an `input_image` part, so a multi-turn
  "now put a hat on it" can edit what it just made) depends on the model's
  declared input modalities: the node feeds it back only when
  `context.input_modalities` includes `"image"`. Runtimes that publish
  modalities (LM Studio / llama.cpp) are detected automatically; a
  passthrough upstream that publishes nothing (OpenAI, **z.ai**) is
  **text-only by default**, so declare it explicitly on a vision-capable
  chat model:

  ```yaml
  zs:
    models:
      glm-4.5v:                  # vision-capable chat model
        context:
          input_modalities: ["text", "image"]
        image_tools:
          generation: { enabled: true, model: sdxl, image_rate: 0.05 }
  ```

  A text-only chat model (e.g. z.ai's `glm-4.x-flash`) still generates and
  displays images fine — it just gets the tool's text status instead of the
  image, and won't attempt edits it can't see. The modality gate is what keeps
  that working: feeding an image back to a text-only model fails the whole turn
  with an opaque `400 Invalid API parameter` (z.ai code `1210`).
- **`context.max_input_images`** caps how many images a single prompt may carry
  to a vision model. Many vision runtimes limit images per prompt (vLLM enforces
  this via `limit_mm_per_prompt` — commonly **2**; LM Studio / llama.cpp
  typically don't cap it) and reject an over-limit request with
  `400 "At most N image(s) may be provided in one prompt."`. A request goes over
  the cap two ways: on `/v1/responses` an image tool feeds its output back
  **alongside** the user's uploads (two uploads + one generated image = three),
  and on **either** endpoint the caller can just send — or replay across turns —
  more images than the cap (a common cause on `/v1/chat/completions`, where many
  clients resend prior-turn images). Set the knob to the runtime's real limit
  and the node trims the **oldest** input images so the count fits (the
  just-produced image and the most recent uploads are kept):

  ```yaml
  zs:
    models:
      glm-4.5v:
        context:
          input_modalities: ["text", "image"]
          max_input_images: 2     # match the upstream's limit_mm_per_prompt
  ```

  Omitted (or `0`) means **no cap** — behavior only tightens once you declare
  the model's real limit. It applies to **both** `/v1/chat/completions` and
  `/v1/responses` (Chat never feeds tool images back, so its count only grows
  from the caller's own images).

  **Backstop (zero-config):** even with the knob unset, the node recovers from
  the limit error on its own — on an `"At most N image(s)…"` `400` it parses
  `N`, trims the oldest images to `N`, and retries the call once (and inside a
  tool loop clamps proactively for the remaining iterations). This backstop
  covers every prompt-carrying path: plain and tool-loop, streaming and
  non-streaming, on both endpoints. So `max_input_images` is a *proactive
  optimization* — set it to avoid the one wasted upstream round-trip the backstop
  costs on the first over-limit prompt — not a correctness requirement. Backends
  that don't emit that error (LM Studio, llama.cpp, OpenAI) are never clamped and
  keep full multi-image input.

#### Two expiry windows, not one

There are two timestamps the operator can think about — `zs.ticket_ttl`
and the settlement deadline (`zs.default_expires_after`, overridable
per-model via `expires_after`) — and they control different things:

| Knob | Default | What it bounds | Who reads it |
|---|---|---|---|
| `zs.ticket_ttl` | 5s | **Open-call window** — how long the client has to POST a sealed request after `/v1/zs/reserve`. The node's local ticket store refuses admission past this. Kept tight so an abandoned reserve frees its slot quickly. | Node-side admission gate only. The contract never sees this directly. |
| `zs.default_expires_after` | 5m | **Default settlement-complete deadline** — the fallback signed `Ticket.ExpiresAt` for any model without its own `expires_after`. | Contract (gates `refund_inactive`), via `Ticket.ExpiresAt`. |
| `zs.models[id].expires_after` | inherits `default_expires_after` | **Per-model settlement-complete deadline** — the window inside which the operator must serve the request AND settle the receipt on chain before the contract opens `refund_inactive`. Baked into the signed `Ticket.ExpiresAt`. | Contract (gates `refund_inactive`) + settlement driver (lapse-grace math layers on top, default 5min more headroom). |

The two windows are **decoupled**: the admission window stays tight (5s)
while the settlement deadline defaults to **5 minutes**, so ordinary chat —
including slower / reasoning models that stream for a minute or two — settles
without any per-model tuning. This does **not** delay the happy path: the
proxy's co-signed atomic settle still fires seconds after delivery. A larger
deadline only widens the window before an *abandoned* ticket becomes
refundable to the payer via `refund_inactive`.

For chat models leave `expires_after` unset — `default_expires_after` (5m)
covers them. Raise `default_expires_after` globally if your typical models run
longer than ~4 minutes. For image / video models declare a per-model
`expires_after` ≥ the worst-case time from reserve through
served-and-on-chain-settled. Validation rejects a `default_expires_after` or
`expires_after` shorter than `ticket_ttl`, since that would put the
contract-side refund window inside the open-call admission window.

#### Or: target Comfy Cloud

To use the hosted service instead of self-hosted ComfyUI, set
`provider: comfyui_cloud` and add a `comfyui_cloud:` block on
`image_llm` AND on each image model:

```yaml
image_llm:
  provider: comfyui_cloud
  comfyui_cloud:
    base_url: "https://cloud.comfy.org/api"  # default; rarely overridden

zs:
  models:
    sdxl-cloud:
      pricing:
        input_rate:  0
        output_rate: 0
      expires_after: 15m
      # Cap concurrent in-flight cloud jobs at your tier's limit
      # (Creator 3, Pro 5). The ticket store refuses admission when
      # this many are in flight, so the operator never exceeds the
      # upstream cap.
      max_active_tickets: 3
      image:
        backend: comfyui_cloud
        image_rate: 0.05
        max_n: 4
        defaults:
          width:  1024
          height: 1024
          steps:  20
          cfg:    7.0
        comfyui_cloud:
          template_path: "~/.config/zs-node/templates/sdxl.json"
```

Then `export NODE_LLM_COMFYUI_CLOUD_API_KEY=<your-key>` before
starting the node. Startup validation refuses an empty key.

A workflow declares its backend in exactly one block —
`image.comfyui` OR `image.comfyui_cloud`, never both. The block
must match the active `image_llm.provider`. To migrate a model from
self-hosted to cloud (or back), swap the block name and the
`backend` value together.

Env var overrides (same convention as `NODE_LLM_*`):

| Variable | Effect |
|---|---|
| `NODE_IMAGE_LLM_PROVIDER` | Override `image_llm.provider` (set to `comfyui`, `comfyui_cloud`, or unset to disable) |
| `NODE_IMAGE_LLM_COMFYUI_BASE_URL` | Override `image_llm.comfyui.base_url` |
| `NODE_IMAGE_LLM_COMFYUI_CLOUD_BASE_URL` | Override `image_llm.comfyui_cloud.base_url` (default `https://cloud.comfy.org/api`) |
| `NODE_LLM_COMFYUI_CLOUD_API_KEY` | Comfy Cloud API key — required when `provider: comfyui_cloud`. Never store in YAML. |

### How billing works

Image work is priced directly in microUSDC with `image_rate` (and
`image_edit_rate` for the edit route): a direct price that scales with the
request's `size` and `quality` — what a GPU actually charges you tracks
image area. Declare each as the **USD price of one 1024²-standard-quality
image**:

```yaml
zs:
  models:
    sdxl:
      expires_after: 15m
      image:
        backend: comfyui
        image_rate:      0.05   # $0.05 for a 1024²-standard image (gen)
        image_edit_rate: 0.10   # $0.10 for a 1024²-standard edit (image → image)
        max_n: 4
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui:
          template_internal:      zimage
          edit_template_internal: flux2_edit
```

The per-image charge is `image_rate × factor(size, quality)`, where:

- **`factor(1024², standard) = 1.0`** — `image_rate` is the price of exactly
  that reference image.
- **Area scales linearly:** `factor = (width × height) / (1024 × 1024)`, so
  2048² ≈ 4× and 512² ≈ 0.25×. A request with no `size` (or an aspect-ratio
  like `16:9`) prices at the 1024² reference.
- **Quality tiers:** `low` ×0.25, `` / `medium` / `standard` ×1.0,
  `high` / `hd` ×4.0 (gpt-image-1-aligned).

So `image_rate: 0.05` charges $0.05 for a 1024²-standard image, $0.20 for a
2048², $0.0125 for a 512²-low, and so on — the node computes the exact figure
from the request, signs it into the receipt tagged `Images` (not tokens), and
sizes the reserve to match. Failures (template rejection, ComfyUI down,
generation error) sign a zero-cost receipt so the proxy can drive
`escrow.settle(amount_charged=0)` and the client is refunded in full; refund
variance on a successful request is near zero by design.

**Rules the validator enforces at startup:**

- `image_rate` is **required** on a served generation surface (and
  `image_edit_rate` on a served edit surface) — there is no other basis.
- A billing rate without its matching template — or a template without its
  rate — is rejected.
- A dedicated image model needs **no** `pricing` entry: it produces no tokens, so
  `image_rate` is the whole basis. It does not inherit `default_pricing` either,
  so that setting keeps applying to your chat models untouched. A `pricing` block
  is still accepted (and validated) if you write one, but the token rates are
  unused on this route.

### Operational notes

- **ComfyUI processes one job at a time per instance.** Concurrency
  caps come from the operator's existing `max_active_tickets` /
  per-model `max_active_tickets` — there is no separate image
  queue. For Comfy Cloud the same knob also gates against the
  subscription-tier concurrent-job cap: set the per-model
  `max_active_tickets` to match (Creator 3, Pro 5) so the ticket
  store refuses admission before a burst of reserves hits an
  upstream 429.
- **Health gate.** A dedicated image-backend `HealthMonitor` runs in
  parallel with the text one (see [Upstream health check § Image
  backend health](#upstream-health-check)). When ComfyUI is
  unreachable, image models drop from `/v1/models` and
  `/v1/zs/details` and image reserves return `503
  provider_unavailable` — independently of the text backend, which
  keeps serving. Watch `zs_image_provider_healthy` and alert on a
  sustained `0`. A request that still races a mid-window outage fails
  fast with a zero-cost receipt (full refund) rather than hanging.
- **Template changes need a node restart.** Workflows are loaded at
  startup; editing the JSON file does not hot-reload.
- **Comfy Cloud cost variance.** Cloud bills by GPU-second
  upstream, but the node's receipt charges `image_rate × factor(size,
  quality)` per image regardless of how long the workflow ran. Pick an
  `image_rate` that covers your worst-case runtime at the tier you're on;
  the operator absorbs the variance.

### Disk cleanup

Every request leaves files on the ComfyUI side: uploaded inputs/masks in
`input/` (named `zs-<random>.<ext>`) and generated images in `output/`
(plus previews in `temp/`). Left alone, these grow without bound.

- **Comfy Cloud** cleans up automatically — the node fires a best-effort
  `DELETE /api/assets/{id}` for the input, mask, and output assets after
  each request. Nothing for you to do.
- **Self-hosted ComfyUI** has no delete API (`/userdata/{file}` only
  touches ComfyUI's settings dir, not `input/`/`output/`). Two options:
  - **Let the node do it (recommended when co-located).** Set
    `image_llm.comfyui.data_dir` to the ComfyUI base directory (the one
    holding `input/`, `output/`, `temp/`). The node then deletes the
    files it created right after each request, by path, using the
    filenames it already knows. The node process must have write access
    to that directory — true when ComfyUI runs on the same host or shares
    a volume. A not-yet-mounted path doesn't block startup; cleanup just
    no-ops (with a WARN) until it appears. The path must be absolute.
    Prefer a **local** filesystem here: the delete runs synchronously on
    the request path, so a slow network mount (NFS/9p) would add its
    unlink latency to the response. For a remote/networked ComfyUI, use
    the cron option instead.
  - **Run your own cron.** Leave `data_dir` unset and clean
    `<comfyui>/input/zs-*.*`, `<comfyui>/output/`, and
    `<comfyui>/temp/` with a cron / systemd timer on whatever cadence
    matches your throughput.

  `data_dir` is self-hosted only; Comfy Cloud ignores any equivalent
  (there is no shared filesystem to unlink from).

## Configuration

### Quick start: `zs-node init`

Rather than write `config.yaml` by hand, point the wizard at your LLM backend
and let it work the rest out:

```bash
zs-node init --base-url=http://127.0.0.1:8080/v1
```

It interrogates the backend and writes a complete, commented `config.yaml`
that it has already proven loads. Specifically it:

- **works out what the backend is** — vLLM, SGLang, llama.cpp, LM Studio,
  Ollama, or a hosted gateway — and picks the matching `llm.provider`;
- **finds the real API root**. If you give it the bare host, or a gateway
  rooted somewhere other than `/v1` (z.ai's `/api/paas/v4`), it finds the path
  that actually serves a model list and tells you it corrected you;
- **checks which endpoints exist**. Whether `/v1/responses` is native decides
  `llm.openai.translate_responses_to_chat`; whether streaming reports a usage
  object decides whether the backend is usable at all — the node bills streaming
  work from that usage and refuses to start without it, so the wizard flags a
  backend that can't report it;
- **probes each model** for tool calling, reasoning efforts, image input,
  per-prompt image caps, cached-token reporting, and the output ceiling, and
  writes the results into `zs.models[].context`;
- **asks you to confirm each model's output ceiling** — the one capability it
  prompts about rather than only reporting. See below;
- **looks up list pricing and limits** in the [models.dev](https://models.dev)
  catalog — its rates are already USD per 1M, the same unit
  `zs.models[].pricing` uses — and applies whatever margin you ask for;
- **runs the provenance gate** and tells you which models would be silently
  dropped from your catalog, proposing the `source: hf:org/model` that fixes it;
- **checks your on-chain identity**: that operator and node records exist, that
  the keystore holds this node's signing key, that the owner is opted into
  USDC, and that the signing address is funded. It never submits a transaction.

Every value it writes is tagged with where it came from, and anything
surprising becomes a note in the file's header.

**On Solana.** `--network=solana-localnet` or `--network=solana-devnet` writes a
Solana node's config: a `chain:` block (`rail: solana` and the cluster's
`network`) in place of the `algod` and `zs.escrow_app_id` settings. The backend
and model steps are the same. The on-chain check reads the program's operator
and node accounts, checks that the keystore holds the node's signing key, that
the key has enough SOL for the node to start and for payers to route to it, and
that the owner has a USDC account for payouts. The signing key loads from the
same `*_MNEMONIC` variables and `ZS_MNEMONIC_URLS` entries as on Algorand, in any
of three forms: a 12- to 24-word wallet recovery phrase (Phantom's or
Solflare's first account), a `solana-keygen` keypair file
(`ZS_MNEMONIC_URLS=signing=file:///path/to/node.json`), or a base58 secret key
from a wallet's "Export private key". A phrase loads as the wallet's first
account, `m/44'/501'/0'/0'`. A plain `solana-keygen new` derives its key with no
path, so the phrase it printed loads a different address here; load its keypair
file instead. When the key is short of SOL, run `zs-node fund-signer --airdrop`
once the config is written; it asks the faucet on devnet or a local validator.
`--from` keeps a Solana config's rail and cluster.

The probe deserves a word. It sends real (tiny, 1–16 output token) requests,
because that is the only way to learn what *your deployment* does rather than
what the model is capable of in the abstract — a vLLM started without
`--enable-auto-tool-choice` cannot tool-call no matter what the model card
says, and the wizard will tell you so. Against a local backend it just runs;
against a metered endpoint it asks first. `--probe=passive` reads metadata
only, and `--probe=none` reads just the model list.

#### The Sizing step

One step asks rather than reports: each chat model's `context.max_output_tokens`.

It gets its own prompt because it is frequently undiscoverable and its absence
is not neutral. A backend only reveals its output cap if it rejects an
over-large `max_tokens` by naming one (many quote the *context length* instead,
which is a different number, and many just clamp silently); the models.dev
catalog covers well-known models and `--offline` removes even that.

If nothing is declared, every caller that doesn't ask for a specific number
falls back to `clamp(context_window / 4, 256, 32768)`. Two things follow, and
they pull in opposite directions:

- long answers get capped at 32768 tokens however large your window is — a
  256K-context model still truncates there;
- a caller that *does* ask for more meets no cap on your node at all, so the
  request reaches your backend and fails there, after the payer's escrow is
  already open.

The second one also decides whether you see that traffic at all. When every
operator serving a model declares a ceiling, the proxy lowers an over-large
`max_tokens` to the largest one advertised — everyone who declared that much
stays eligible and everyone who declared less is dropped, with price and
responsiveness still deciding who among the eligible gets it. So a generous
ceiling buys you a place in the running rather than the request itself; a small
one keeps you out of the running entirely. A single operator declaring nothing
disables the lowering for the whole model, since an undeclared cap means
unbounded and the request is taken at face value — though only operators the
payer could actually route to count, so a staging node's missing ceiling doesn't
affect production traffic.

The wizard pre-fills your existing value if you have one, then whatever it
discovered, then a suggestion of a quarter of the context window. Press enter to
take it. Answer `0` for "no separate cap beyond `context_window`".

The value must be **below** `context_window`. A reservation covers input plus
output, so a cap at or above the window leaves no room for a prompt: no request
fits, and your node is never selected for that model. The wizard refuses such an
answer and `zs-node doctor` fails on it. The daemon also warns at startup, but
only when both values are in the config file — it cannot see a window that comes
from backend discovery, which is why `doctor` (which re-probes) is the check that
catches every case.

Useful invocations:

```bash
# Re-interrogate an existing config; your own rates and settings are kept.
zs-node init --from=config.yaml --dry-run

# A paid gateway: probe two models and resell at a 25% margin.
export NODE_LLM_OPENAI_API_KEY="..."
zs-node init --base-url=https://api.z.ai/api/paas/v4 --models=glm-4.6,glm-4.5-air --margin=25

# Unattended provisioning.
zs-node init --base-url=http://vllm:8000/v1 --network=mainnet \
  --operator-id=7 --node-id=1 --non-interactive --yes

# A Solana devnet node.
zs-node init --base-url=http://127.0.0.1:8080/v1 --network=solana-devnet

# Just the findings, as JSON.
zs-node init --base-url=http://127.0.0.1:8080/v1 --report=- --dry-run
```

Two things it will never do: write an API key or a mnemonic into the file
(those come from the environment), and overwrite an existing config without
keeping a `.bak` copy. Run `zs-node init -h` for the full flag list.

**What `--from` keeps.** Your rates, your declared `source:`, your settings,
your `tee:` block (copied as your file writes it, comments included, and never
with a `NODE_TEE_*` value in it), and your declared `context.reasoning` block
all survive a re-interrogation — the
daemon resolves the same conflict the same way, a declared context block
replacing discovery wholesale, so the wizard doesn't get to disagree with it.
When your block and the fresh probe differ, the generated file carries a note
saying what was kept and what the probe found; delete the block and re-run to
adopt the probe's answer.

One exception, and only one: an `allowed_efforts` tier the backend **answered
with a refusal** is dropped, because keeping it is a guaranteed 400 for any
client that selects it. Everything else is left alone — a tier the card doesn't
document was never asked about, and a tier whose probe request hit a 500 or a
timeout was asked but never answered. Neither is a rejection, and a re-run in
the middle of an upstream wobble must not quietly shrink your config. That is
the same split `doctor` reports: what it fails on, `init --from` drops; what it
warns about, `init --from` keeps.

> One wrinkle worth knowing: `llm.provider: openai_passthrough` requires a
> non-empty `NODE_LLM_OPENAI_API_KEY` at startup even when your backend needs
> no authentication. If yours is unauthenticated, export any placeholder. The
> wizard notes this in the generated file.

### Writing it by hand

Start from `node/config.example.yaml` — it ships with every field commented. The
operator/escrow config lives under the top-level **`zs:`** section, and its
environment overrides use the **`NODE_ZS_*`** prefix.

### Minimal production config

Everything a node needs to admit, serve, and settle — and nothing that already
has a working default. Provide secrets through the environment, never the file:

```bash
export OPERATOR_SIGNING_MNEMONIC="word1 word2 ... word25"
export NODE_LLM_OPENAI_API_KEY="sk-..."
```

```yaml
server:
  listen: ":9090"            # public bind (dual-stack); serve HTTPS via tls.mode: acme (or one reverse proxy)

algod:
  network: "mainnet"         # localnet | testnet | mainnet (defaults to mainnet)

llm:
  provider: "openai_passthrough"
  openai:
    base_url: "https://api.openai.com/v1"
    # api_key comes from NODE_LLM_OPENAI_API_KEY — never put it in YAML

zs:
  operator_id: 42            # from your createOperator call (required)
  node_id: 1                 # this node's id from createNode (required)
  settlement_db_path: "/var/lib/zs-node/settlement.db"  # durable path; the
                             # default is in-memory (dev-only, lost on crash)
  models:                    # at least one priced model
    gpt-4o-mini:             # frontier-whitelisted → no `source` needed
      pricing:
        input_rate: 0.15     # USD per 1M input tokens
        output_rate: 0.60    # USD per 1M output tokens
```

That's the whole file. On a public network (`testnet` / `mainnet`)
`zs.escrow_app_id` defaults to the canonical ZeroSignalEscrow app id for that
network, so it's omitted above — set it only to pin a custom deployment (see
[ZeroSignalEscrow app id](#zerosignalescrow-app-id)). Non-frontier / open-weights
model ids additionally need a `source:` under the always-on provenance gate — see
[Model identity](#model-identity-provenance-gate) below.

### Serving both rails (Algorand and Solana)

One node can serve Algorand payers and Solana payers at the same time. Keep the
Algorand config as it is (no `chain:` block, or `rail: algorand`) and add a
`rails.solana` block for the Solana side:

```yaml
rails:
  solana:
    base_path: /sol            # the default; the Solana side is served under it
    chain:
      network: devnet          # a Solana node's chain block (rpc_url, program_id, open_policy, ...)
    zs:
      operator_id: 3           # your Solana operator and node accounts
      node_id: 1
      settlement_db_path: "/var/lib/zs-node/settlement-solana.db"
      ticket_ttl: 20s          # Solana allows at most 30s; defaults to zs.ticket_ttl
      min_charge:
        lamports: 10000
```

Register the node on each chain at its own URL. On Algorand that is the node's
usual URL, for example `https://node.example.com`. On Solana it is the same host
followed by the base path: `https://node.example.com/sol`. Payers on each chain
then reach only their side, through relays as well as directly.

The two sides share the backend, the models and their prices, the built-in
tools, the rate limits, and the listener with its TLS certificate.
`zs.max_active_tickets` and the per-model overrides cap the requests running on
both sides together, because both run on the same backend.

To keep the Solana side from taking the Algorand side's capacity, for example
while it runs on devnet beside Algorand mainnet, give it a cap of its own:

```yaml
rails:
  solana:
    zs:
      max_active_tickets: 2
```

The Solana side then counts its requests apart, up to that many per model and
never more than the node's own cap for the model, and none of them count
against the Algorand side's. The backend can then be running both sides' caps
at once, so set the two so their sum is something the backend can serve.
`zs-node doctor` compares that sum with the backend's capacity, and
`provider: local` sizes llama-server's `--parallel` (when
`llm.local.parallel_slots` is unset) and its KV cache for the sum.

Each side keeps these separate:

- **Keys.** The Algorand signing mnemonic and the Solana signing key load from
  the environment as they do on a single-chain node, and both can be loaded at
  once: each side takes the keys in its own form and finds its `signing_addr`
  among them. The Algorand side logs a WARN for each Solana key it skips, which
  is expected here. Under `tee.mode` on dstack, where the compose passes only
  `OPERATOR_SIGNING_MNEMONIC` and `ZS_MNEMONIC_URLS`, put both keys in
  `ZS_MNEMONIC_URLS` as `literal:` entries
  (`algo=literal:<25 words>,sol=literal:<phrase or base58 key>`); adding a
  variable instead changes the measured compose. `zs-node fund-signer` reports
  the Solana key.
- **Settlement ledgers.** With a durable ledger, each side needs its own
  `settlement_db_path`. The node refuses to start if they are the same file or if
  only the Algorand side has one.
- **Signing-balance warnings.** `zs.signing_balance.warn_below_algos` applies to
  the Algorand key and `warn_below_sol` to the Solana key.
- **Ops endpoints.** The Solana side's `/healthz`, `/livez` and `/metrics` are
  under the base path, for example `/sol/metrics`. Scrape both sides. The root
  `/healthz` answers for the whole node: it stays `200` while either side
  serves (with `"rail":"draining"` once the Algorand side is evicted) and turns
  `503` only when both drain, so point the load balancer's readiness probe at
  it. `/sol/healthz` is the Solana side's alone.
- **Capacity metrics.** `zs_reserve_inflight_slots` and
  `zs_reserve_capacity_slots` on each side report the one shared pool, so both
  sides show the same numbers. Read one side; don't add them. With
  `rails.solana.zs.max_active_tickets` set, each side reports its own.
- **Relay capacity.** Each side forwards up to 256 relay requests at once, so
  the node as a whole forwards up to twice that.
- **Eviction.** If one chain evicts or unregisters your operator, that side stops
  taking reserves and advertising models while the other keeps serving. The node
  exits once both are gone.
- **TEE evidence.** Under `tee.mode` each side publishes its own attestation
  (`/v1/zs/attestation` and `/sol/v1/zs/attestation`), bound to that side's
  sealing key, operator and node; both come from the same enclave. A set
  `tee.attestation.evidence_cache_path` gets a `.solana` sibling for the Solana
  side's cache (`last.json` → `last.solana.json`).

`zs-node doctor` checks both chains, and `zs-node init --from` keeps the block.
The `zs-node settlement` commands read the Algorand ledger only.
`NODE_RAILS_SOLANA_CHAIN_NETWORK`, `NODE_RAILS_SOLANA_CHAIN_RPC_URL` and
`NODE_RAILS_SOLANA_CHAIN_PROGRAM_ID` override the block's chain values; use the
RPC one for a paid RPC URL that carries a key.

Limits:

- The node's own chain must be Algorand. A `rails.solana` block on a Solana node
  is refused.
- A free image model is refused, as it is on a Solana node.
- Both registrations name the same host, which publicly links your Algorand and
  Solana operators.

### Commonly tuned knobs (all optional)

Everything below already has a working default — set only what you want to
change. `node/config.example.yaml` ships the fully-annotated superset (every
field, commented); reach for it when you need a knob not listed here.

- **Capacity** — `zs.max_active_tickets` (`16`) and `zs.payer_slot_cap` (`4`,
  per-model per-payer; `0` disables) bound concurrency; both take per-model
  overrides. Raise/lower for your hardware — see
  [Capacity & memory](#capacity--memory).
- **Ticket windows** — `zs.ticket_ttl` (`5s`, reserve→consume; does *not* limit
  inference duration) and `zs.default_expires_after` (`5m`, settlement-complete
  deadline; per-model `expires_after` overrides).
- **Fee recovery** — `zs.min_charge.output_tokens` (`1000`) sets a per-request
  floor; `zs.min_charge.algo_txns` (`0`) recovers the ~7,000 µALGO of network
  fees per paid request when set to `~7` on a live deployment. See
  [How billing works](#how-billing-works).
- **Multi-model catch-all pricing** — `zs.default_pricing` (`input_rate`,
  `output_rate`, optional `cache_read_rate`) prices any *discovered* upstream
  model that has no per-model `zs.models` entry. Under the provenance gate only
  frontier-whitelisted ids survive this path, so give open-weights models an
  explicit `zs.models` entry with a `source` (see
  [Model identity](#model-identity-provenance-gate)).
- **Built-in tools** — on by default (web search, web read, get-time), configured
  under `zs.builtin_tools`:
  - `web_search.safe_search` — `strict` \| `moderate` \| `off` (default
    `moderate`; an unknown value is a hard startup error). Set `off` only if you
    intend to return unfiltered results.
  - `web_search.max_results` (`10`, range `1..25`), `web_search.timeout` (`15s`),
    `web_read.max_bytes` (`65536`), `web_read.max_download` (`4194304`),
    `web_read.max_concurrent` (`4`), `web_read.timeout` (`15s`), plus an
    `enabled` toggle on each tool.
  - `web_read` fetches the page and converts it to markdown **in-process** — no
    intermediary service is told what your users asked to read, and the site
    sees your node's IP. Two ceilings apply: `max_bytes` caps the markdown the
    model receives (context guard), `max_download` caps the raw page pulled off
    the wire before conversion. Over the download ceiling the read is
    **refused**, not truncated; half an HTML document converts to nonsense.
    `max_download` below `max_bytes` is unsatisfiable and is a hard startup
    error (compared on *effective* values, so an explicit `0` still means the
    default).
  - **`max_download` is not a memory budget.** Converting a page peaks at
    roughly **20–70x** the page's own size — the readability pass builds and
    scores a DOM of the whole document, and the multiple depends on page
    structure. So raising `max_download` raises RAM use by a large multiple, not
    by the same number of bytes. The `4 MiB` default is ~2x the largest
    real-world article observed (a long, link-dense page is ~2 MB; a typical one
    is 200-350 KB).
  - **`max_concurrent` (`4`) is what bounds the total**: peak is roughly
    `max_download` x (20-70) x `max_concurrent`. It is the lever to lower on a
    memory-capped deployment, because it costs **latency** — reads queue —
    rather than capability; lowering `max_download` for the same purpose makes
    large pages permanently unreadable instead.
  - **This is what makes the node's memory use spiky**, so it drives the number
    when the node runs under a container / cgroup limit rather than owning a
    machine. Measured on shipped defaults with 16 concurrent readers: **~270 MB**
    peak process memory on ~2 MB pages (the largest real article observed),
    **~560 MB** when every reader nearly fills the 4 MiB ceiling — both on
    ordinary page structures, and a pathological one costs several times more per
    byte. For a serving node budget **2 GiB** with **`GOMEMLIMIT=1700MiB`**
    (~85%); `max_concurrent: 1` brings that to **1 GiB** / `850MiB`. A relay-only
    node runs no tools and needs none of this headroom. Measured effect of the
    knob under the same load: 1 → 153 MB, 2 → 220 MB, 4 → 345 MB, 8 → 513 MB peak
    live heap.
  - **`GOMEMLIMIT` is not optional, and the runtime will not infer it.** Go's GC
    lets the heap grow past what's live before collecting, so a burst can trip a
    cgroup limit the live heap never approached; `GOMEMLIMIT` is a soft limit
    that makes the GC lean in as it nears the ceiling instead. Note the
    asymmetry, which is easy to guess wrong: Go 1.25+ **does** read the cgroup
    CPU limit (so `GOMAXPROCS` needs no setting — and setting it disables that),
    but no released Go reads the cgroup *memory* limit. The proposal to add it
    (golang/go#75164) is still open and unimplemented.
  - `web_read.allow_private_targets` (`false`) — **localnet/dev only.** Web read
    refuses URLs resolving to private / loopback / link-local / carrier-NAT
    addresses, checked against the address actually being dialled (so a public
    hostname pointing inward, or DNS rebinding, is refused too). Since the node
    does its own fetching, disabling this lets a crafted URL probe your LAN or
    cloud metadata endpoint. Enabling it logs a startup WARN. The `web_read`
    counterpart of `zs.allow_private_relay_targets`. Note this is *network*
    defense; the separate *provenance* gate — the model may only read a URL the
    user gave it or a prior search returned — is always on and not configurable.
  - **Source favicons** (`favicons.*`, on by default) — after a search round on
    the **streaming Responses path** the node fetches each result site's
    `/favicon.ico` and inlines the bytes on the round's status frame, so chat
    clients show real site marks on the source chips. Nothing happens on
    `/v1/chat/completions` or on non-streaming requests — neither has a status
    frame to carry them — so on a Chat-heavy node you will see no favicon
    egress at all. **The node fetches them because the client must not**: a browser
    loading `https://thatsite.com/favicon.ico` would tell every host in a search
    result the user's IP address and when they looked, and those hosts are
    picked by a search backend steered by a model-chosen query. Sealed to the
    caller like every other frame, so a relay sees nothing.
    - `favicons.timeout` (`1.2s`) bounds one tool call's whole fetch batch, not
      one site. It is **not** a per-turn bound: a turn can run several tool
      calls and up to `max_iterations` of them, and each call with fresh hosts
      pays it again. In practice the cache is what keeps that small — a hit
      costs nothing, hosts repeat heavily within a turn, and a host already
      sent on the stream is skipped outright.
    - `favicons.cache_max_bytes` (`4194304`) budgets the in-memory host→icon
      cache — the reason a warm node is free. In memory only, never on disk,
      keyed by bare host, and holding nothing but a site's public brand asset.
    - `favicons.max_bytes` (`16384`) caps one icon; oversize is dropped, not
      truncated. Raising it does nothing — it is **silently clamped** to the
      16 KiB the wire format carries, since fetching bytes the frame would then
      discard is pure waste. `favicons.cache_ttl` (`24h`) is how long a
      resolved icon stays fresh; a miss is re-probed after 1/24th of it, and a
      fetch that merely timed out is not cached at all.
    - `favicons.enabled: false` turns it off — worth doing on a node with
      metered or locked-down egress, since this is the one path that contacts
      hosts the node was not otherwise going to fetch (a search result the model
      never reads). Clients then show a generic link glyph, which is also what
      they show for any site with no favicon.
    - `favicons.allow_private_targets` (`false`) — **localnet/dev only**, same
      guard and same warning as `web_read.allow_private_targets` above.
  - Loop guards: `max_iterations` (`20`, absolute chat→tool→chat ceiling,
    advertised to clients as `max_tool_iterations`) and `max_stalled_iterations`
    (`3`, repeat-call "stuck in a loop" guard; node-internal, not advertised).
  - `builtin_tools.enabled: false` turns the whole subsystem off (including
    `zs_get_time`). `zs_image_search` is **force-disabled in code** regardless of
    config — its DuckDuckGo image backend is broken until a working provider is
    wired up.
- **Settlement retention** — `zs.settlement_retention` (`720h` / 30 days) and
  `zs.settlement_retention_interval` (`1h`) auto-purge terminal ledger rows to
  keep the SQLite file bounded (negative disables); `settlement_lapse_grace_seconds`
  (`300`) and `settlement_watchdog_seconds` (`30`) tune finalization timing. See
  [Settlement-store retention](#settlement-store-retention-auto-purge).
- **Oracle** — `zs.oracle.*` (`coingecko`, `30s` refresh, `5m` max staleness,
  `0.01` floor) feeds the ALGO/USD price for fee *display* only; it is not in the
  ticket-pricing path, so a stale oracle never blocks a reserve. Touch only for a
  custom price source.
- **Streaming timeouts** — `server.write_timeout` and `llm.openai.timeout` both
  **default to `0`** (disabled), which is exactly what long-lived SSE streams
  need, so they're omitted from the minimal config above. Don't set either to a
  non-zero value — it will truncate streams mid-response.
- **Streaming keepalive** — `server.sse_keepalive_interval` (`15s`) emits a
  `: zs-keepalive` SSE comment during any stretch where a streaming response
  produces no bytes (a long prefill before the first token, or a gap between
  tokens), so a TLS reverse proxy in front of the node — or a relay in front of
  you — doesn't reset the idle HTTP/2 stream at its own idle timeout (a truncated
  response that surfaces to the caller as a mid-stream error). The comment is
  ignored by every SSE client and never touches billing. If your front door has
  an aggressive idle timeout (e.g. an nginx `proxy_read_timeout` of 30s), set
  this comfortably below it; `0` disables it.
- **Graceful shutdown / drain** — `server.drain_grace` (`20s`),
  `server.drain_timeout` (`5m`), `server.shutdown_timeout` (`30s`). On SIGTERM the
  node **stops taking new work but always finishes the inference it already
  accepted**, in three stages:
  1. Immediately: it stops advertising models on `/v1/zs/details` and
     `/v1/models`, refuses new reservations with `503 node_draining`, sheds new
     relay circuits, and reports `503 {"status":"draining"}` on `/healthz`. Peers
     re-probing during your restart route to another operator instead of opening
     escrow against a node that is about to exit — which is what stops a rolling
     update from stranding payers' USDC until `refund_inactive`.
  2. `drain_grace`: tickets **issued before** the drain are still honored, so a
     request already on the wire lands rather than losing an escrow it has
     already opened. New reservations stay refused throughout.
  3. `drain_timeout`: shutdown waits for admitted inference to finish. Size this
     for the **worst-case single response you serve** (a long stream, a video
     render) — the point is never to truncate work a payer has paid for, and
     there's no value in setting it above whatever per-request timeout fronts the
     node. If you sent the SIGTERM, a **second** one skips the wait when you need
     the process gone now — but only then: a drain the node started on its own
     (eviction / unregister, or a listener failure) deliberately ignores your
     first SIGTERM so a routine stop can't truncate inference on a surviving
     listener, and runs to `drain_timeout`. Use SIGKILL if you must cut that
     short. Setting `drain_timeout` to `0` skips the inference wait and kills
     in-flight work — note it **also disables `drain_grace`**, since the grace
     hold runs inside the same wait (quiescing still happens either way).

  Then `shutdown_timeout` bounds the final connection close (inference has
  already drained, so it can stay short). Unlike the other two it has no `0`
  opt-out: `0` would let a connection that never closes hang the process past
  your orchestrator's deadline, so it's coerced back to `30s`.

  Total with the defaults: **5m50s (350s)**. Every layer that can kill a
  connection — supervisor, container runtime, load balancer, orchestrator — has
  to be sized for that, and probes have to be split readiness/liveness or the
  drain gets killed by your own liveness check. See
  [Graceful shutdown](#graceful-shutdown) under "Run the node" for the knobs per
  platform, the managed-Kubernetes ceilings, and a worked example.
- **Server / logging** — `server.read_timeout` (`30s`), `server.idle_timeout`
  (`120s`), `logging.level` (`info`), and `logging.format` (`json` — friendlier
  for log aggregators) are all defaulted.
- **OpenAI safety identifier** — `zs.inject_safety_identifier` (`false`) opt-in:
  fills OpenAI's `safety_identifier` from the verified payer.

> **Streaming usage is mandatory, not configurable.** The node forces
> `stream_options.include_usage` on every streaming chat request and bills from
> the resulting usage chunk. It runs a one-shot usage probe at startup and
> **refuses to boot** against a backend that doesn't report usage (an older/strict
> OpenAI-compatible proxy that rejects the field). There is no
> `inject_usage_chunk` knob — an old config that still sets it loads fine and the
> key is ignored. A completed stream that reports no usage bills an estimated
> fallback (never zero), so a one-off missing chunk still pays the operator.
>
> The startup probe is a real, minimal (`"ping"`, streamed) inference against
> your backend, so on a metered upstream (e.g. OpenAI/xAI via
> `openai_passthrough`) each boot costs a tiny, nonzero amount. If your backend
> requires xAI-style zero-data-retention, the probe verifies that too — a
> non-ZDR xAI fails to boot rather than serving.
>
> **Large models: expect a slow first boot, and one WARN that is not an error.**
> The probe is by construction the first request your backend sees, so on a local
> runtime it waits out the model being read from disk into VRAM — measured at
> 4-7 minutes for a 48 GB GGUF, disk-bound rather than GPU-bound. When no
> response frame arrives inside the first minute the node logs
> `no frame within the budget — the backend may still be loading weights onto the
> device; retrying once` and waits up to a further 20 minutes, repeating a
> `still waiting on the backend … the node is not hung` WARN once a minute so the
> wait is never silent. **Those WARNs on a large-model node are normal**; the line
> that matters is still `startup usage-reporting probe failed`, which is the one
> that stops the boot.
> **The retry is offered only to the runtimes that load weights here** —
> `llm.provider` of `local`, `kronk`, `llamacpp`, or `lmstudio`. On
> `openai_passthrough` there is nothing on this host to wait for (it may front a
> hosted API), so a minute of silence is still fatal at one minute. If you front
> a local engine through `openai_passthrough`, name the runtime instead and you
> get the retry.
>
> The consequence to plan for is that a node on one of those four runtimes whose
> backend **accepts the connection and then never answers** — blackholed, wedged,
> or hung — takes about 21 minutes to give up instead of one, so set orchestrator
> startup probes accordingly. A backend that *refuses* the connection or fails
> DNS still fails in seconds: there is no stall to be ambiguous about, so the
> retry never engages. A SIGTERM or Ctrl-C during the wait shuts the node down
> cleanly — the boot is interruptible for exactly this reason — so a rollout that
> decides to stop waiting does not have to `kill -9`.
> There is no knob for either budget: the retry measures your disk for you, and
> the numbers vary by more than a factor of two on identical hardware.

Per-model declarations carry more than pricing — `context` (sizing / modalities /
reasoning ceilings), `tags`, and per-model capacity caps. Those are covered under
[Pricing](#pricing) and [Model identity](#model-identity-provenance-gate); the
annotated `config.example.yaml` shows every field on a model entry.

### Model identity (provenance gate)

So the same underlying model resolves to **one** canonical name across
operators — instead of fragmenting under each operator's free-typed id —
the node requires every advertised model to carry a **checkable identity**.
A model is advertised (and therefore reservable) only if it **either**:

- declares a well-formed **`source`** — a scheme-tagged pointer to the public
  artifact it *is*: `source: "hf:org/model"` (or `"hf:org/model@revision"`),
  **or**
- **is named after its HuggingFace repo** — if the wire id is itself an
  `org/model` pair (e.g. `Qwen/Qwen2.5-7B-Instruct`), the node auto-derives
  `source: "hf:<id>"` at load (logged at startup), so you don't restate the id
  as a source, **or**
- **is sourced by the backend itself** — [Kronk](#option-2c--kronk-provider-kronk)
  knows which artifact each GGUF came from (its models directory is laid out as
  `<org>/<repo>/<file>.gguf`) and hands the node `hf:<org>/<repo>@<rev>`. That is
  the only reason a Kronk node's GGUF-derived ids carry real provenance at all —
  neither the bare file stems of Kronk ≤ 1.31.3 nor the canonical
  `<org>/<file stem>` of 1.31.4+ names the repo (see
  [Option 2c](#option-2c--kronk-provider-kronk)). It
  fills a gap, never overrides you: a `source:` you declare always wins, **or**
- has a wire id on the built-in **frontier whitelist** of vendor-hosted models
  (`gpt-4o`, `claude-opus-4-5`, `gemini-2.5-pro`, `grok-4.5`, `glm-5.2`,
  `kimi-k2.6`, …). The whitelist entry *is* their provenance — declare no
  `source` for them. For the closed-weights vendors that's the end of it (there
  is no repo to point at). For the whitelisted models whose weights *are*
  published — the GLM and Kimi families — the node additionally attaches the
  real repo for you (`glm-5.2` → `hf:zai-org/GLM-5.2`, logged at startup), so
  your hosted-API spelling clusters with operators serving that same repo
  self-hosted instead of showing up as a separate model. Leave it to the node:
  declaring it by hand pins today's mapping and opts you out of later
  corrections.

  Provider-qualified spellings of a whitelisted model clear the same gate when
  the prefix is a known routing vendor: for example, `x-ai/grok-4.5`,
  `google/gemini-2.5-pro`, and `z-ai/glm-4.6` fold onto the same curated entries
  as their bare forms. This is deliberately narrow: an arbitrary `org/model`
  string is not frontier-whitelisted merely because it has a slash.

```yaml
zs:
  models:
    qwen2.5-7b-instruct:                       # an open-weights id you renamed
      source: "hf:Qwen/Qwen2.5-7B-Instruct"    # ← required: links it to the HF repo
      pricing: { input_rate: 0.1, output_rate: 0.3 }
    Qwen/Qwen2.5-7B-Instruct:                  # id IS the repo → source auto-derived
      pricing: { input_rate: 0.1, output_rate: 0.3 }
    gpt-4o-mini:                               # frontier-whitelisted → no source
      pricing: { input_rate: 0.15, output_rate: 0.60 }
    glm-5.2:                                   # whitelisted + open weights →
      pricing: { input_rate: 0.6, output_rate: 2.2 }   # repo attached for you
```

The gate is **always on** — there is no config knob to disable it. (A configured model that declares neither a `source` nor a
whitelisted id is **dropped from `/v1/models` and `/v1/zs/details`** (and
is unreservable) with a one-shot startup WARN naming the dropped ids.

Notes:

- **`default_pricing` interaction (read this if you auto-advertise an upstream's
  model list).** With `zs.default_pricing` set, the node also advertises every
  id the upstream *discovers*. Those discovered ids have no `zs.models` entry,
  so they can't declare a `source` — under the gate **every non-frontier
  discovered model is dropped** (only whitelisted ids, like `gpt-4o`, and ids a
  backend sources for itself, like Kronk's, survive).
  Because a discovered id isn't in your config, the **startup** WARN can't name
  it; instead the node logs a **one-shot runtime WARN per dropped discovered
  id** the first time it's advertised. If you relied on `default_pricing` to
  expose a fleet of open-weights models without per-model config, those vanish
  from `/v1/models` — give each one a `zs.models` entry with a `source:`
  (which also lets you price it) to get it advertised again.
- **Auto-inference is syntactic, not verified.** The `hf:<id>` derived from an
  `org/model`-shaped id is operator-*attested* exactly like one you declare — the
  gate is offline and does not confirm the repo exists. It fires only when you
  declared no `source`, only for non-image / non-frontier ids (including the
  recognized provider-qualified spellings above), and an explicit `source`
  always wins; a renamed or single-word id (no slash) still needs `source`
  spelled out. If an unrecognized `org/model`-shaped id is not really a public
  HF repo, fix the wire id or declare its real public `source` rather than
  relying on the syntactic guess. On a
  backend that sources its own models the guess also **loses to the backend**,
  because a slash in the wire id isn't always an org/repo boundary — Kronk's
  `<file stem>/<profile>` extension ids would otherwise infer a repo that
  doesn't exist. Your own declared `source:` still outranks both.
- **The frontier open-weights repo is attested too.** The `hf:` repo the node
  attaches to a whitelisted GLM/Kimi id says "this id names that model", not
  "these are the repo's bytes" — a vendor API may serve a quant or a private
  revision of it. It is grouping/display information, never a routing or
  settlement input, and — like every other source — an explicit `source:`
  overrides it. Both derivations are logged at startup, so what the node
  attached is always visible in the log.
- A declared-but-**malformed** `source` (e.g. `"not-a-real-ref"`) is a **hard
  startup error** regardless of the gate — fix or remove it.
- **Image models are exempt** — see [Image-only operator
  mode](#image-only-operator-mode). A ComfyUI workflow maps to no single HF
  repo, so a model with an `image:` block never needs a `source`.
- `source` is **advisory** — it does not prove the served bytes match the repo,
  and it does **not** affect routing, price, or settlement; it drives the
  catalog gate and client-side grouping/display only. See [Model weights
  digest](#model-weights-digest-advisory) below: the node computes and
  advertises a `weights_digest` for cross-operator comparison, and — when it
  holds a digest and HF discovery is on — checks it against the artifacts your
  declared `source` repo actually publishes (`weights_registry_match`). That
  check is still advisory: it never gates anything, and a mismatch is a flag for
  you to look at, not a penalty.
- Declaring a `source` also lets the node enrich the model from HuggingFace for
  clients to display — this is **on by default**
  (`zs.coordinates.discover_huggingface: true`). Two things come from the HF
  fetch:
  - **Tags**: the model author's curated `cardData.tags` (e.g. `medical`,
    `code`) are auto-exposed as the model's `tags`, **unioned** with any
    `context.tags` you declare — so you don't hand-maintain them. These are
    warmed for your whole served set at startup so they ride the bare
    `/v1/zs/details` list every client polls. The HF-discovered tags are an
    advisory **display** layer: the union can only *add* labels (it never
    removes the `context.tags` you declared), and — unlike your `context.tags`
    — they are **not** part of the signed operator-policy fingerprint
    (`policy_hash`), so a node's advertised `tags` are a superset of its
    hash-covered ones. Content-gating still works: `nsfw` is declared in
    `context.tags`, so it stays hash-covered.
  - **Coordinates**: params / family / quantization, surfaced on the lazy
    per-model drill-in (`?expand=coordinates`).

  The fetch is cached per repo for the process lifetime (one call per model) and
  fail-open. Set `discover_huggingface: false` only for a node that must make no
  outbound calls to huggingface.co — with it on, the node fetches each served
  model's repo once near startup, which reveals the served set to HF (that set is
  already public on `/v1/zs/details`). Discovery keys on the HF repo ref: a
  model with no `source` is still discovered when its **id** is itself an
  `org/model` HF repo (the id is used as the fallback ref); ids that aren't a
  single `org/model` pair (e.g. `gpt-4o-mini`) are skipped, never guessed at.
  **To confirm it's working:** watch the
  `zs_hf_coordinates_total{result}` metric (a `hit` rate means it's resolving;
  `error` means HF is unreachable/blocked) or the per-lookup `hf coordinate
  lookup` DEBUG log line; a model's `tags` on `/v1/zs/details` should include
  its HuggingFace labels. A startup INFO line confirms discovery is enabled and
  another (`warming HuggingFace model tags`) confirms the warm kicked off.

### Model weights digest (advisory)

Alongside `source` (model identity — *what family/repo is this*), the node
can compute a cryptographic digest of the actual served weight bytes and
advertise it as `weights_digest` on `/v1/zs/details` — *are two operators
claiming the same model id actually serving the same bytes*
(cross-operator mismatch detection). It never gates admission, price, or
settlement, and an operator can misreport it until a future TEE /
measurement-transparency binding makes it unforgeable.

It is no longer *purely* advisory, though, and that changed recently: a digest
that **contradicts what your peers publish** now costs you placement in payer
routing. See "What a contradicted digest costs you" below — the short version is
that publishing nothing is still free, and publishing something your competitors
disagree with is not.

> **TRUST CEILING — read this before treating `weights_digest` as proof of
> anything.** This digest is **self-reported by the operator's own node**, at
> every configuration described below. Nothing today stops an operator from
> pasting in a well-known model's *genuine* public checksum via `weights.digest`
> while actually serving completely different weights — the node performs
> **zero verification** of a `digest:` pin; it only checks the string is
> shaped like `sha256:<64 hex>`. Cross-operator mismatch detection (comparing
> digests across operators serving the same model id) does **not** catch this:
> it only flags *disagreement*, and a liar who copies the correct hash
> produces none. Even the fully-computed cases don't close the gap, because
> nothing ties "the file the node hashed" to "the bytes actually answering a
> request" without the node also being the one serving them — see
> `weights_digest_trust` below for how much (or little) that matters per
> configuration. The only thing that makes this unforgeable is a future
> hardware-attested binding (TEE / measurement-transparency, Layer 6 of
> `model_digest.md`) — until then, treat `weights_digest` as a tool for
> catching *accidental* drift (a stale file, a wrong quant) and sloppy
> mismatches, not as evidence against a deliberately dishonest operator.
> The registry cross-check described below (`weights_registry_match`) narrows
> this without closing it: it adds an independent party, but an operator who can
> report a digest they don't serve can equally report one the registry happens
> to publish.

```yaml
zs:
  models:
    qwen2.5-7b-instruct:
      source: "hf:Qwen/Qwen2.5-7B-Instruct"
      weights:
        files: ["Qwen2.5-7B-Instruct-Q4_K_M.gguf"]  # resolved against `root`, or CWD if root omitted
        # root: "/models/qwen"                        # optional; absolute paths in `files` also work
        # digest: "sha256:...."                        # optional precomputed pin — see below
```

Notes:

- **You usually don't need to configure anything.** For `provider: "local"`,
  the node already knows the GGUF path from `llm.local.models[].model_path`
  and hashes that automatically — no `weights:` block required. For
  `provider: "kronk"` the node asks Kronk which artifact it loaded and takes the
  digest Kronk attests for it, also with no config. Declare `weights.files`
  yourself only for `lmstudio` / `llamacpp` / `openai_passthrough` / `vertexai`,
  or for a Kronk whose management API you've locked down (below), where the node
  has no local file path and no runtime report to fall back on.
- **Three states, all advisory:**
  - `weights_digest: "sha256:<hex>"` — the node hashed local files, the serving
    runtime attested the digest, or you supplied a precomputed `digest:` pin.
  - `weights_unverifiable: true` — no usable digest (remote provider, image
    model, a hashing failure, or a runtime that won't vouch for its own
    artifact). The *reason* (`no_local_weights` / `runtime_unverified` /
    `split_weights` / `image_model` / `hash_failed`) only appears on the deep
    `?expand=digest&model=<id>` path, not the bare list.
  - both absent — no `weights:` block and no provider fallback applies, or
    the background compute hasn't published its first snapshot yet.
- **How the digest is computed:** one file (GGUF) → that file's raw
  `sha256:<hex>`, byte-identical to `sha256sum model.gguf` and HuggingFace's
  LFS `oid sha256`. Multiple files (safetensors shards + tokenizer/config, or a
  split GGUF's parts) → each file's content digest, sorted and folded together
  under a domain tag. **Names, paths and sizes are not part of it**, so renaming
  a declared file doesn't move the digest and a runtime that renamed the
  artifacts on download still agrees with you. See the caution below on
  upgrading.
- **Computed once at startup, in the background** — not on every
  `/v1/zs/details` poll, so hashing a multi-GB weight set never blocks
  boot or adds request latency. It also means a file swapped in after
  startup won't be reflected until the node restarts.
- `digest:` skips local hashing and advertises a precomputed pin verbatim
  (e.g. baked into a confidential-compute image at build time) — the same
  seam a future TEE / measurement-transparency binding will use to make the
  digest unforgeable instead of merely self-reported. As the TRUST CEILING
  box above says, this is also the *weakest* of the three ways a digest gets
  produced, since the node performs no hashing at all.
- **Image models are exempt**, same reasoning as `source`: a ComfyUI
  workflow maps to no single weights repo.

#### How much to trust a digest: `weights_digest_trust`

A `weights_digest` string looks the same regardless of how it was produced —
which is exactly the problem the TRUST CEILING box calls out. To make that
distinction visible (not "verified," just *visible*), the deep
`?expand=digest&model=<id>` path also reports `weights_digest_trust` for a
verifiable model, one of:

| `weights_digest_trust` | How it's produced | What it does (and doesn't) tell you |
|---|---|---|
| `node_supervised` | `provider: "local"` with **no** `weights:` block — the node itself execs `llama-server --model <path>` and hashes that exact path. | The strongest of the four: there is no separate operator-declared file list that could quietly diverge from what's actually loaded, because the node constructed the launch command itself. Still not proof — an operator with host/root access could swap the file after the startup hash, or run the node itself on a compromised or dishonest host. |
| `runtime_attested` | `provider: "kronk"` with **no** `weights:` block — the node asks Kronk's integrity API which artifact it loaded, and takes the digest Kronk states it verified against that file. Automatic; no config. | The node hashed nothing itself and is relaying a claim, so it ranks below `node_supervised`. It ranks *above* `operator_declared` because the claim comes from the process actually serving your requests and names the artifact that process really loaded, rather than a path you typed. Note what it does **not** say: Kronk does not re-hash per request — it verified earlier and tracks file metadata to notice changes since, so this is "the bytes matched when last checked". |
| `operator_declared` | An operator-supplied `weights.files` path — used automatically for `lmstudio` / `llamacpp` / `openai_passthrough` / `vertexai`, or explicitly overriding the `local` / `kronk` defaults. | The node genuinely hashes real bytes at that path, but has **no supervisory tie** to whatever process is actually answering requests (an externally-run `llama-server`, vLLM, LM Studio). The declared path and the serving engine can diverge without the node ever knowing. |
| `operator_pinned` | An operator-supplied `weights.digest` pin. | **No local hashing occurs at all.** This is a bare assertion, indistinguishable on the wire from a value copied verbatim off a public model's real checksum while serving something else. Treat this tier as no more trustworthy than the `source` field itself. |

These tiers are listed strongest-first and are meant to be **ranked**, not merely
told apart. The distance between the ends is the whole point: the top two mean a
process hashed real local bytes and reported what it found, while `operator_pinned`
means a human typed a string nothing ever checked. If you are choosing between
configurations, that ranking is the thing to optimize — and the cheapest way to
climb it is usually to declare *less*, not more (see below).

Practical takeaway: if you run `provider: "local"` or `provider: "kronk"` and
don't override it with your own `weights:` block, you get the strongest tier
available to your setup **for free** — no config needed. If you must declare
`weights.files` or `weights.digest` because you're fronting an external engine
(vLLM, LM Studio, `llama-server` run outside the node's supervision),
understand that you're asking clients to trust your operator-supplied word a
little (`operator_declared`) or a lot more (`operator_pinned`) than they'd need
to for a node-supervised model. `weights_digest_trust` is absent on the bare
list (deep-path only, like `weights_unverifiable_reason`) and empty for an
unverifiable model (there is no digest to have provenance about).

**Kronk specifics.** The integrity API shares the admin grant that gates
`/kronk/models`, so under any `KRONK_AUTHORIZATION_MODE` except `open` the node
can't read it and those models fall back to `no_local_weights` (or to whatever
`weights:` you declare) — you'll see one INFO line at startup naming the
failure. A model whose artifact Kronk hasn't verified, or has marked stale after
the file changed, comes back without a digest as `runtime_unverified`; declare
`weights.files` yourself if you need one.

**Multi-part (split) GGUFs are covered.** Every model above HuggingFace's 50 GB
per-file cap ships as several parts, and Kronk reports a content digest for each
one. The node folds those into a single composite and advertises it as
`runtime_attested`, so a frontier-scale model gets the same tier a small one
does. Two consequences worth knowing:

- **All parts or none.** If Kronk hasn't verified every part, the model reports
  `runtime_unverified` rather than a digest over the verified subset — that
  would describe weights nobody is serving. `split_weights` now means only that
  the parts couldn't be combined at all (fewer than two of them).
- **Declaring `weights.files` for the same parts agrees with it.** Both are
  folded the same way — the artifacts' content digests, sorted, with no
  filename, path or size — so a declaration matching what the runtime loaded is
  *corroborated* by it and promotes to `runtime_attested`. You don't need to
  declare anything; if you do, it's a free upgrade rather than a conflict.

The registry cross-check below asks about each artifact rather than the folded
digest (no repository publishes a fold), so a multi-artifact model matches only
when the set is one model the source repo publishes: every artifact is present,
and for each one the repo names as a shard (`…-00003-of-00009.gguf`) your set
holds that whole shard group — not parts from two quantizations, and not a
subset. Files the repo does not name as shards (a projection alongside the
weights) are judged by presence alone, and a set may hold more than one whole
group, as a sharded pipeline does. `weights_registry_path` is empty on such a
match: no single page prints the value being advertised.

:::caution Upgrading changes multi-file digests
The fold used to include each file's path and size (`zs-weights-digest-v1`).
It no longer does. If you declare a **multi-file** `weights.files` set, the
`weights_digest` you advertise **changes** when you upgrade to this version, and
until your peers serving the same model upgrade too, you and they will report
different digests for identical weights. Single-file models are unaffected —
their digest is still plain `sha256sum`.
:::

#### Does the source repo actually publish it: `weights_registry_match`

Whenever the node holds a digest — however it was produced — it also asks the
model's `source` repo whether that exact content digest is one of the artifacts
it publishes, and reports the answer on the same deep
`?expand=digest&model=<id>` path:

| `weights_registry_match` | Meaning |
|---|---|
| `matched` | The repo publishes that digest. |
| `mismatch` | The repo's artifact list was read in full and does **not** contain it. |
| `unchecked` | No conclusive lookup: no `source`, `discover_huggingface: false`, a gated/private/missing repo, a network failure, or a repo with too many files to rule it out. |

Read it **together with** `weights_digest_trust`, never alone. The pair is the
point: `node_supervised` + `matched` is your node hashing the file it launched
and an independent registry agreeing, which is the strongest evidence available
short of hardware attestation. `operator_pinned` + `matched` corroborates
nothing at all — the operator could have copied that digest off the very page
being consulted.

The comparison is by **content, not filename**, and that is load-bearing rather
than an implementation detail: runtimes rename artifacts on download. A real
Kronk install serves HuggingFace's `Qwen3.6-35B-A3B-Q8_0.gguf` as
`mtp-Qwen3.6-35B-A3B-Q8_0.gguf`, and stores that repo's `mmproj-F16.gguf` under
the weights file's own stem — both match fine, because only the digest is
compared.

#### When your own runtime contradicts you

If you declare a digest (`weights.digest`, or a `weights.files` set the node
hashes) **and** the serving runtime independently reports loading a different
artifact, the node advertises the **runtime's** digest, reports
`runtime_attested`, sets `weights_declaration_conflict: true`, and logs a WARN
naming both values. Your declaration does not win: it is an assertion, while the
runtime's report is evidence about the file actually loaded, and publishing the
assertion over the evidence would put the node's name behind a claim it can see
is contradicted.

This is deliberately the sharpest signal in the block, because pasting a
well-known model's real digest into `weights.digest` is the cheapest possible way
to claim weights you don't serve — it needs no code, just a config line, and it
sails through the registry check (the claim and the corroboration come from the
same page). The one thing it can't silence is your own runtime.

It is **not** an accusation, and the common cause is innocent: pinning the digest
of a model's original repo while serving a GGUF quantization of it produces a
genuine, honest conflict, as does declaring a file set that is a sibling of what
the backend loaded. If you see this and neither applies, check `zs.models[].weights`
against what your backend is really running. To make the warning go away in the
honest case, just drop the declaration — a Kronk-backed model needs no `weights:`
block at all, and reports `runtime_attested` on its own.

Two things never trigger it: a runtime digest the runtime itself hasn't verified
(that's not evidence, so your declaration stands), and `provider: "local"`, where
the node hashes the path it launched and there is no second opinion to consult.

**A `mismatch` is not an accusation.** It logs a WARN naming the model, and the
honest explanations are common: you serve a locally requantized or repacked
copy (its bytes genuinely aren't the repo's), or the repo re-uploaded the file
after you pulled it. Nothing is gated on the verdict itself — the digest is
still advertised, still participates in cross-operator comparison, and
admission, pricing, and settlement are untouched. A payer's router never reads
this field at all (it is yours to report, so rewarding a `matched` would reward
whoever claims most confidently); what it reads is the digest, and a requantized
copy can cost you placement through the peer comparison below rather than
through this verdict. If neither explanation applies, check that `source:` names
the repo you're actually serving. Setting `discover_huggingface: false` turns
the check off along with the rest of the HF lookups; every digest then reports
`unchecked`.

#### What a contradicted digest costs you

The reference proxy and the web client both demote a candidate whose
`weights_digest` disagrees with its peers, and it is worth understanding exactly
when that fires, because it is the one place any of this touches your revenue.

The rule: when **two or more distinct operator owners** advertise the same digest
for a model, an operator advertising a *different* digest for that model drops to
the **tail** of the payer's candidate list for that request. It is still
routable — a last resort, not an exclusion — but every agreeing peer is tried
first.

What does *not* cost you anything:

- **Publishing no digest.** Silence is free, always. Every hosted-passthrough
  model is permanently in this state (there is no local file to hash for
  grok / gpt / claude), so penalizing it would penalize honesty.
- **A `mismatch` or an `unchecked` registry verdict on its own.** Payer routers
  don't read those fields.
- **Your self-reported trust tier.** `node_supervised` earns you no placement.
  Nothing you say about your own digest can raise you — only a peer's digest can
  lower you.
- **Being outnumbered by one operator's fleet.** The count is over distinct
  *owners*, so a competitor spinning up nodes cannot vote you down.
- **A two-way split.** If the operators serving a model divide evenly, nobody is
  demoted — an even split identifies no outlier.

The honest way to land here is to serve a **requantized or repacked** copy under
the same model id everyone else uses: your bytes really do differ, and the router
can't tell your Q4 repack from a substitution. The fix is to say so — point
`source:` at the quantization's own repo, or advertise it under its own model id.
Both are more accurate anyway, and both move you into your own identity group
where the comparison no longer applies.

### Pricing

Both `zs.models[].pricing` and `zs.default_pricing` use **USD per
1,000,000 tokens** — the unit most AI providers quote pricing in. Vendor
pricing pages can be pasted in verbatim (`gpt-4o-mini`: $0.15 / 1M
input → `input_rate: 0.15`, $0.60 / 1M output → `output_rate: 0.60`).

These rates are **net of the protocol fee** — the amount you receive. The
protocol fee (`protocolFeeBps` on the escrow contract) is added **on top** and
paid by the payer; the node grosses up the escrowed `max_price` at reserve so
the escrow covers your charge plus the fee. Set your rates to what you want to
keep per 1M tokens — there's no need to inflate them to absorb the fee.

You must set **at least one of**:

- `zs.default_pricing` — a single rate applied to every model the LLM
  provider discovers (LM Studio's `/api/v1/models`, llama.cpp's `/v1/models`,
  the OpenAI passthrough's `/v1/models`). Operators with a homogeneous
  fleet ("everything I serve is $X / 1M") only need this one block — no
  per-model entries required.
- `zs.models` — operator-declared per-model entries. Without
  `default_pricing`, only models with an explicit non-placeholder
  `pricing` entry here are servable (back-compat with pre-`default_pricing`
  configs). A `pricing` block that sets at least one rate — including
  `input_rate: 0, output_rate: 0` — fully specifies that model's price.
  An **empty** `pricing: {}` (or an omitted `pricing` field) is a "use
  the default" placeholder: valid only when `default_pricing` is set, and
  **rejected at startup otherwise** so a forgotten rate can't slip through
  as $0. To offer a model free, say so explicitly with
  `pricing: {input_rate: 0, output_rate: 0}` — see "Free models" below.

Resolution order at reserve time, per request:

1. `models[<model>].pricing` with at least one rate set (including a
   deliberate `0`/`0`) → use it verbatim; an omitted side counts as `0`.
2. `models[<model>]` present with `pricing` omitted or empty (`{}`) →
   `default_pricing` (which must be set, or the config wouldn't have
   started).
3. Model absent from `models` → `default_pricing` if set (which may
   itself be `0`/`0` — a free node).
4. Otherwise → reject with `unsupported_model`.

Eligibility (whether a reserve is even attempted, regardless of pricing):

- Models declared under `zs.models` are always eligible — operators
  can serve models the runtime doesn't surface (e.g. an alias).
- Models surfaced by the LLM provider's discovery are eligible iff
  `default_pricing` is set.
- Anything else is rejected with `unsupported_model`.

The reserve flow:

1. Client requests a ticket sized for `max_output_tokens`.
2. Node converts USD/1M → microUSDC/1M directly (`ceil(usd_per_1m *
   1_000_000)`). USDC is dollar-pegged with 6 decimals, so the
   conversion is exact and oracle-free.
3. The resulting microUSDC-per-1M rate is **pinned into the signed
   ticket** and is the amount the escrow contract locks via the
   `usdcPayment` AssetTransfer.
4. Settlement charges deterministically against that pinned rate (both
   legs billed exactly per actual token, then clamped up to the
   ticket's per-request minimum charge and down to `max_price`, which
   was reserved to cover that floor — so `amount_charged ≤ max_price`
   always holds).

The CoinGecko ALGO/USD oracle is read at reserve time and returned to
the proxy as `algo_usd_price` so clients can show ALGO *network fees*
(open + ack-settle group fees) in dollars; it is also the input to the
optional µALGO component of the per-request minimum charge (see
"Per-request minimum charge" below). Oracle unavailability does not
block a reserve — it just zeroes that one component for the cycle.

Pricing policy:

- Reserve: `max_price` is the exact rate-based ceiling
  (`ceil(input_tokens × input_rate / 1M) + ceil(max_output_tokens × output_rate / 1M)`),
  bumped up to cover the ticket's `min_price` when that floor is larger (tiny
  paid requests — see "Per-request minimum charge" below). `input_tokens` is
  **overridden by the node** to `context_window − max_output_tokens` whenever
  `zs.models[<model>].context` declares a `context_window` for the model — see
  "Context-window-ceiling enforcement" below. Models without a declared
  `context_window` accept the proxy's `input_tokens` verbatim.
- Settlement: both legs billed exactly per actual token; the total is then
  clamped up to the per-request minimum charge (see below) and down to
  `max_price`. Unused microUSDC refund automatically. When you set an optional
  `cache_read_rate`, the input leg splits — the upstream's cached-read subset
  bills at `cache_read_rate` and the rest at `input_rate` (see "Cached-token
  pricing" above); this only ever lowers the charge, so `max_price` is unchanged.

#### Free models

A rate of `0` is allowed, but it has to be **explicit** — the node
refuses to start on a config that just leaves a rate blank, so a
forgotten price can't quietly become $0. Two ways to offer a model at
no charge:

- **Whole node free** — set `zs.default_pricing` to `{ input_rate: 0,
  output_rate: 0 }`. Every model the LLM provider discovers (and any
  `zs.models` entry that inherits the default via an omitted or empty
  `pricing` block) is then served for free.
- **One model free** — add a `zs.models[<id>].pricing` entry with
  `input_rate: 0` and `output_rate: 0` spelled out. An explicit `0`/`0`
  entry is always free — it never inherits `default_pricing` — so you
  can mix free and paid models freely (`local-llama-free` at `0`/`0`,
  `gpt-4o-mini` at its real rate, etc.). Only an omitted or empty
  `pricing: {}` inherits the default, and a placeholder with no default
  is rejected at startup.

For a free model the issued ticket has `max_price == min_price == 0`
(the minimum charge below also bypasses free models), the escrow
group's USDC transfer is a 0-amount AssetTransfer, settlement charges
`0`, and `/v1/zs/details` advertises the model with
`input_rate_usd_per_1m` and `output_rate_usd_per_1m` both `0` (the
fields are emitted as `0`, not omitted — a $0 rate is a real
advertised value). It is **not** entirely costless to the caller — the
proxy still pays the usual Algorand network fees on `open()` +
ack-`settle()`, and a small box minimum-balance is locked for the
ticket's lifetime and refunded at settlement.

Free tickets are also **rationed per payer by the escrow contract**: at
most 20 per fixed 24-hour window, the window starting at that payer's
first free ticket. This is protocol-wide, not an operator knob — the
cap lives in the contract, applies across every node in the network,
and the count is spent at `open()` and never given back (a refunded or
lapsed free ticket does not restore it). The counter lives in a
per-payer box, so a payer cannot reset it by opting out of the escrow
app and back in; their first free ticket permanently spends a small
box MBR (~0.0225 ALGO) out of their prepaid pool, which is why a
client's deposit sizing has to account for it. Your node checks the payer's
remaining allowance at reserve time and refuses an over-quota caller
with `403 free_quota_exhausted` (the message and `Retry-After` name the
reset), so the caller gets a clear answer instead of an `open()` that
reverts on chain. Expect a low background rate of these
if you serve a popular free model; it is normal, not a fault. Watch
`zs_reserve_free_quota_total` to see it. Paid reserves never consult
the quota.

#### Per-request minimum charge (`zs.min_charge`)

Every paid-model ticket carries a `min_price` (microUSDC) that
settlement clamps `amount_charged` up to whenever there was real usage.
It is the **larger of two components** — whichever yields the bigger
microUSDC amount — both configured under `zs.min_charge`:

```yaml
zs:
  min_charge:
    output_tokens: 1000   # token component (default 1000; 0 disables)
    algo_txns: 0          # µALGO component (default 0 = disabled; recommend 7)
```

- **Token component (`output_tokens`)** — a tiny successful response
  bills as if it produced at least this many output tokens at the
  ticket's output rate. `tokenFloor = ceil(output_tokens × output_rate / 1M)`
  microUSDC. Default `1000`, so a short response still bills as if it produced
  at least 1000 output tokens — the near-zero-bill protection. Set it to `0`
  to opt out, or higher to charge more on short responses. Self-gating: a model
  whose output rate is `0` contributes `0`.
- **µALGO component (`algo_txns`)** — the operator fee-pools the whole
  `open()` + atomic `settle()` flow, ~7,000 µALGO of Algorand network
  fees per served *paid* request:
  - `open()` — **2 × `minTxnFee`**: the `usdcPayment` + `open` AppCall
    group.
  - `settle()` — **5 × `minTxnFee`** on a paid steady-state settle: the
    operator + payer co-signed transactions, plus the 3 USDC disbursement
    inners (refund, payout, treasury fee).

  The settle fee is sized to the disbursement inners that will actually
  fire, so it is not always 5. A **free model** disburses nothing and
  settles for **2**; a request **billed 0** fires only the refund and
  settles for **3**. Most failures are billed 0 — every failure caused by
  your own infrastructure is (see [When a failed request still
  bills](#when-a-failed-request-still-bills)), so those settle for 3. A
  node's first settles of each UTC day cost 1 more, or up to 4 more after
  weeks idle, to bring its daily revenue history up to date. That lasts
  until the node sees one of the day's settles finish, usually under a
  minute.

  Set `algo_txns` to the count of `minTxnFee` units to recover; the node
  converts it to microUSDC at reserve using its cached ALGO/USD oracle —
  `algoTxnFloor = ceil(algo_txns × 1000 × algo_usd_price)`. Default `0`
  = disabled; the recommended enabled value is **`7`** (`2` open + `5`
  settle). This component applies only to paid models and only when the
  oracle has a fresh reading at reserve.

`min_price = max(tokenFloor, algoTxnFloor)`, pinned on the issued
ticket. The inference-failure short-circuit (`(0, 0) → 0`) is preserved
— a failed request still refunds in full even though you paid the gas.

**Defaults.** With `output_tokens: 1000` and `algo_txns: 0` (the defaults — you
can omit the block entirely), only the token floor applies: rate-based billing
with a 1000-token output minimum.

**Worked examples.** Model with `$0.60/1M` output rate:
- token component: `ceil(1000 × 600000 / 1M) = 600` microUSDC ≈ `$0.0006`.
- with `algo_txns: 7` and an oracle reading of `$0.18`/ALGO: µALGO
  component `ceil(7 × 1000 × 0.18) = 1260` microUSDC ≈ `$0.001260`.
- `min_price = max(600, 1260) = 1260`. A tiny request that would bill
  `$0.00015` on rate alone instead bills `$0.001260`.

**How the floor applies.** `min_price` is a floor on the *total* charge, not on
the output component alone: a short response with a large prompt is billed
`rate_based` whenever its input portion by itself already exceeds the floor, and
is clamped up to `min_price` only when the whole request would otherwise settle
below it.

**Operator-visible side effect.** For tiny paid requests, the
`max_price` the node escrows is bumped up to cover `min_price` (the
contract escrows `max_price`, and `min_price ≤ max_price` must hold).
Payers will see the open-time USDC escrow temporarily exceed what
rate-only math would suggest; the residual settles to the operator or
refunds to the payer based on actual usage, same as any over-reservation.

**Oracle outage.** When the ALGO/USD oracle is stale or never populated
at reserve time, the µALGO component drops to `0` for that reservation
cycle (the token component is unaffected — it's pure config). New
reservations continue to succeed; in-flight tickets are unaffected
because `min_price` was pinned at reserve.

**Free models** bypass the floor entirely — both components evaluate to
`0`, so the ticket carries `min_price = 0` regardless of `min_charge`.

**Discovery surface.** The configured token count, the µALGO-component
count, and that component's current microUSDC value are advertised on
`/v1/zs/details`:

```json
{
  "min_charge_output_tokens": 1000,
  "min_charge_algo_txns": 7,
  "min_charge_microusdc": 1260
}
```

`min_charge_algo_txns` / `min_charge_microusdc` are `0` (omitted) when
that component is disabled or the oracle is unhealthy. A client computes
the effective floor for a model as `max(ceil(min_charge_output_tokens ×
model_output_rate_microusdc_per_1m / 1e6), min_charge_microusdc)`. The
proxy aggregates all three per operator on `/v1/zs/operators`.

#### Context-window-ceiling enforcement

When `zs.models[<model>].context.context_window` is set, the node
ignores the proxy-supplied `input_tokens` on every reserve and uses
`context_window − max_output_tokens` as the input side of `max_price`. This
is the only correct ceiling: the upstream LLM bills accumulated history from
server-side response chains (`previous_response_id`) and node-injected
built-in tool results, neither of which the proxy can see at reserve time.

Practical effects:

- `max_price` for the same client request is materially larger than it would
  be under proxy-side estimation. For `gpt-4o-mini` (128K context) the
  per-turn ceiling is ~$0.026; for premium long-context models it can be
  several dollars per turn. The payer escrows that amount via the contract's
  `usdcPayment` and gets the unused portion (`max_price − amount_charged`)
  refunded automatically at settlement.
- Operators bill **actual** upstream usage (from the LLM's `usage` reply),
  so per-turn revenue is unchanged. The ceiling only affects what's
  temporarily locked, not what's collected.
- A model declared under `zs.models` without a `context` sub-block
  **opts out of this protection**. The node trusts the proxy's
  `input_tokens` verbatim, and any input billed beyond it (chained history,
  tool injection) is silently absorbed by the operator. Configure
  `context` for every declared model unless you have a deliberate reason
  not to.

You can update `zs.models[<id>].pricing` and reload — in-flight tickets
carry their own pinned rate, so a price change only affects new reserves.
(See [Day 2 § Update pricing](#update-pricing).)

### Spending grants

A payer can put USDC into the escrow as a **spending grant** and list the
keys that may spend from it, each with its own limits. That suits agents such
as CI jobs: the key needs no USDC, no ALGO or SOL, and no account on chain.
When one of those keys reserves on your node, the ticket is paid from the
grant, and you are paid from the ticket as usual.

There is nothing to configure. Three things are worth knowing:

- **You pay the same network fees** as for any other ticket: your signing
  address sends the `open()` and the settlement, and the agent never pays.
- **The grant's owner chooses who may be paid.** A grant can name up to
  8 operators. If yours isn't among them, your node refuses with
  `403 grant_operator_not_approved` and the caller goes to another operator.
- **A ticket must be over within 24 hours**, counting its lifetime
  (`expires_after`) and the settlement grace. A model whose `expires_after` is
  close to a day can't be bought from a grant (`403 grant_ticket_too_long`).

On Algorand your node accepts grants once the deployed escrow contract has
them. It checks at startup, so **restart it after a contract update**. Until
then it logs `the deployed escrow app has no spending grants` at startup and
answers these reserves with `400 grants_unsupported`; everything else works as
before.

A free model on Algorand can't be bought from a grant (`403
grant_free_ticket`). On Solana it can, and it spends nothing from the grant.

### Capacity & memory

- `zs.max_active_tickets` — **default per-model concurrency cap**.
  Reserve returns 429 when a model is at its cap. Each model has an
  independent pool; per-model overrides live at
  `zs.models[<id>].max_active_tickets`. There is no shared cross-model
  ceiling. Defaults to 16.
  - **Match it to what the backend will actually run.** Set it **too high** and
    you admit work the backend won't take, so under load the excess stalls or is
    rejected upstream with the payer's escrow already open. *No one is
    overcharged* — a failed request settles at zero and the escrow refunds in
    full — but the caller loses the round trip and re-reserves elsewhere, on a
    failure *other* callers' concurrency caused that they had no way to avoid,
    and you pay for a settle transaction that earned nothing. Set it **too low**
    and reserves are turned away with `429 no_capacity` before they ever reach a
    backend that had room, so paid work routes to another operator while your
    hardware idles.
  - A backend that publishes its own concurrency lets you stop guessing:
    [Kronk](#option-2c--kronk-provider-kronk) reports a per-model
    `admission-capacity` and llama-server reports `total_slots`. `zs-node init`
    sizes this from whichever is available, and `zs-node doctor` reports a
    config that has since drifted — as a **failure** when you admit more than
    the backend will (the paid-for-refusal case) and a warning when you admit
    fewer. Nothing recomputes it at runtime; it is a policy value, and it is
    fingerprinted into the `config_hash` you advertise.
  - The wizard's own prompt is the last word — it offers the derived number and
    tells you where it came from, but your answer wins. Raise it past what the
    backend admits and it says so, both on screen and in the generated file's
    notes; it does not stop you.
  - Before raising it, confirm the cap was the thing actually binding:
    `zs_reserve_capacity_denied_total{model}` is the "we turned callers away"
    counter, and it stays flat if the ceiling was somewhere else.
  - Note the interaction with `zs.payer_slot_cap` below: at its default of 4, a
    single payer can hold four of the pool's slots — half a pool of 8.
- `zs.payer_slot_cap` — **per-payer concurrency cap _within_ a model's
  pool**. Bounds how many of a model's `max_active_tickets` slots a single
  authenticated payer (`payer_addr`) may hold at once, so one funded account
  can't reserve a model's whole pool and starve everyone else. Reserve
  returns `429 payer_slot_cap` (a distinct code from `no_capacity`) when a
  payer is already at its cap. Defaults to **4**; per-model override at
  `zs.models[<id>].payer_slot_cap`; `0` disables the per-payer cap (the
  model-wide `max_active_tickets` still applies). This is a *concurrency*
  cap — the complementary *rate* limit is the `reserve_per_account` bucket
  (see [Rate limiting](#rate-limiting-public-facing-nodes)). It is only
  sybil-robust when payer-signature verification is on (`require_payer_sig`,
  default on): an unauthenticated `payer_addr` is rotatable, so a payer that
  can spoof the address just sidesteps the cap.
- `llm.local.parallel_slots` — concurrent llama-server inference sessions.
  `0` (default) auto-derives from `max_active_tickets`.
- KV cache memory ≈ `context_window × parallel_slots × per-token-bytes`.
  Auto-derivation means raising `max_active_tickets` raises VRAM. A config
  that fits at 4 slots may OOM at 16. Verify against the
  `llama-server slot config` startup log.

### Settlement DB

| Value | Behavior | Use |
|---|---|---|
| `<path>` (e.g. `/var/lib/zs-node/settlement.db`) | Durable SQLite (WAL) | **Production** |
| `:memory:` | Ephemeral SQLite | Tests / smoke |
| `""` (unset) | In-memory store | Dev only — non-durable |

Back up the file like any small SQLite DB: `sqlite3 settlement.db ".backup
/path/to/backup.db"` (or copy while the node is stopped). The contract's
`refund_inactive` backstop protects payer funds even if you lose the
ledger, but you'll lose visibility into in-flight settles.

### Inspecting and repairing the settlement ledger

The `zs-node settlement` subcommand reads (and, for `import`, writes)
the same SQLite ledger the running daemon uses — SQLite WAL makes the
concurrent access safe, so you don't need to stop the node. It requires
`zs.settlement_db_path` to point at a durable file (an in-memory store
lives inside the daemon's process and a separate CLI can't reach it).

```bash
# List ledger rows (optionally filter by status)
zs-node settlement list
zs-node settlement list --status=failed

# Show one entry in full
zs-node settlement get --ticket-id=<base64>
```

`import` recovers a ticket the node **served but never recorded** — a lost
`MarkServed` write, a ledger restored from an older snapshot, etc. Without
a row in the ledger the settlement driver never acts, so the USDC the
on-chain `open()` locked eventually flows back to the payer via the
contract's `refund_inactive` backstop and the operator forfeits payment
for work it did. `import` re-inserts the `served` row from the on-chain
ticket box; the driver then posts the operator-side `settle()` and — with
no proxy co-signer for a missed ticket — finalizes it with `settleLapsed()`
once the grace window passes (it settles lapsed). It needs a non-zero
`zs.escrow_app_id` (settlement is an on-chain action — there is no
escrow to settle against when the app id is 0).

```bash
# Preview first: reads the on-chain box, writes nothing
zs-node settlement import --ticket-id=<base64> --dry-run

# Re-insert the served row
zs-node settlement import --ticket-id=<base64>
```

`--amount-charged` (microUSDC) defaults to the ticket's on-chain
`max_price` (the contract maximum); pass a smaller positive value if you
know the actual usage. If the payer holds a receipt your node signed for
less, a current payer freezes a claim above it instead of letting it lapse,
and stops routing to your node. Claim no more than the receipt's amount when
you know it. To fully refund the payer instead, don't import —
use `refund-inactive` (below), or let the contract's `refund_inactive`
backstop run on its own. `--processing-ms` feeds the operator latency
metric on settle (`0` is fine). `--input-tokens` / `--output-tokens` /
`--body-hash` are recorded on the reconstructed receipt for completeness;
nothing on the lapse path verifies them.

`import` also reads the ticket's node box and warns when the signing key
your node uses (`zs.signing_addr`, or the node box's key when that's unset)
isn't that node's current signing key on chain. The contract
checks the node's half of `settle()` against that key, so settles are
refused until the two match (see [Rotate the signing key](#rotate-the-signing-key)).

`import` refuses (with an explanation) when the on-chain box is gone
(already settled or refunded), is not `OPEN` (e.g. `PENDING_SETTLE` —
`settleLapsed()` will finalize it without your help; `FROZEN` — see the
disputed-tickets section below), belongs to a different operator, or its
settle deadline (`expires_at + settlement_grace_seconds`) is too close to
or already past — after that deadline the contract gates `settle()` shut
and the operator can't be paid. The ticket is identified by its base64
`ticket_id` (the value from the original `reserve` response / the receipt).

**Past-deadline missed tickets.** A `STATUS_OPEN` ticket whose settle
deadline has passed can't be settled by anyone — the funds are the
payer's now. The only on-chain action left is `refundInactive(ticket_id)`,
which refunds the payer's escrowed USDC + the box MBR (ALGO), deletes the
box, and ticks the operator's refunded-inactive fail counter. Anyone can
call it (the payer or a keeper bot will eventually), but you can close it
out yourself from the node's signing key:

```bash
zs-node settlement refund-inactive --ticket-id=<base64> --dry-run
zs-node settlement refund-inactive --ticket-id=<base64>
```

It needs a non-zero `zs.escrow_app_id` and the signing-key mnemonic in
the keystore. It refuses when the box is gone, before the deadline (the
ticket can still settle — use `import`), when the operator has a pending
`settle()` claim on-chain (that finalizes via `settleLapsed()`
automatically), or when the ticket is `FROZEN`.

### Settlement watchdog

`zs.settlement_watchdog_seconds` (default `30`) is how long the node
waits after a request completes before its settlement driver considers
firing a standalone `settle()` for that ticket. The wait gives the proxy
time to sign the operator-pre-signed atomic settle group it received in
the response and acknowledge it — the typical happy path, where that
single 2-tx group finalizes the ticket and the operator's outer-fee
budget on `gtxn[0]` covers the entire settlement. A proxy on proto 9.12
or later sends the group back on `/v1/zs/settle-ack` and the node
submits it; an older proxy, or one with no 9.12 relay to carry the
ack, broadcasts it itself.

If the watchdog is too short, the driver pre-empts the proxy's atomic
group: the contract's same-side idempotency tweak still finalizes
correctly (so payers are unaffected), but every pre-emption costs the
operator ~5,000 µALGO of outer-fee on a standalone settle that wasn't
needed. Tune up if the proxy's atomic-settle latency is consistently
above this window; tune down only if a metric proves it.

- `0` (or unset) — apply the default `30`.
- `-1` — fire immediately (no watchdog). Useful for tests; not
  recommended in production unless you've measured negligible proxy
  atomic-settle volume.

### Settlement-store retention (auto-purge)

The settlement SQLite ledger inserts one row per served request and
never deletes them on its own. Over time the file grows without
bound, even though rows in terminal states (`settled` and `failed`)
have no further use. Two knobs control the background janitor that
keeps the file bounded:

- `zs.settlement_retention` (default `720h` / 30 days) — terminal
  rows whose most recent state transition (`updated_at`) is older
  than this are deleted by the janitor. In-flight rows (`served`,
  `settling`, `pending_lapse`, `lapse_settling`) are **never**
  purged regardless of age — those are still active state-machine
  work and silently disposing of one would mask a settlement bug.
  Set to a negative duration (e.g. `-1s`) to disable retention and
  keep terminal rows forever.
- `zs.settlement_retention_interval` (default `1h`) — how often
  the janitor sweeps. A negative duration disables the janitor
  entirely; an operator who wants manual control can still run
  `sqlite3 settlement.db 'DELETE FROM settlement_entries WHERE ...; VACUUM;'`
  at their leisure.

The DELETE is run in 5000-row batches so the SQLite writer lock is
released between chunks, letting concurrent settle/lapse writes from
the driver interleave instead of stalling behind one giant
transaction. After the deletes finish, the janitor runs `PRAGMA
incremental_vacuum` to truncate freelist pages and return the disk
back to the OS. Unlike a full `VACUUM`, incremental_vacuum doesn't
rebuild the whole file — it acquires the writer lock for milliseconds
rather than seconds — so the driver only sees a brief pause.

**Auto-vacuum mode.** A database sitting in SQLite's default
`auto_vacuum=NONE` is upgraded when the node opens it — in that mode
`incremental_vacuum` is a no-op and the file accumulates free pages
instead of shrinking. The node runs `PRAGMA auto_vacuum =
INCREMENTAL` followed by a one-shot `VACUUM`, which is the only way
SQLite applies the mode change to a database that already has
tables. Two INFO log lines bracket the operation (`auto_vacuum
migration starting…` and `auto_vacuum migration complete`) so a
startup stall is attributable; the runtime cost is bounded by the
current size of `settlement.db`. **Disk requirement: VACUUM rebuilds
the file into a temp blob and atomically renames, so it transiently
needs ~2× the current DB size of free disk on the volume holding
`settlement.db`.** A database already in INCREMENTAL (or FULL) mode
is left untouched, so this is paid at most once.

**Equivalent env vars:**

- `NODE_ZS_SETTLEMENT_RETENTION` (Go duration: e.g. `720h`, `48h`, `15m`)
- `NODE_ZS_SETTLEMENT_RETENTION_INTERVAL` (Go duration)

### Ticket TTL and request lifecycle

`zs.ticket_ttl` (default `5s`) is frequently misread as a cap on
how long inference can run. It isn't. It controls only the
**reserve-to-consume window**: the time between `GET /v1/zs/reserve`
and the actual inference `POST /v1/chat/completions` (or
`/v1/responses`). Expiry is checked at `Consume()`, which runs at the
very top of the inference handler. A POST that arrives after `expires_at`
gets HTTP 402 `ticket_invalid`; one that arrives in time proceeds
normally for as long as inference takes.

This window covers only the **client/proxy round-trip**: proxy
processing, submitting the `open()` group on-chain to obtain its txid,
and sending the sealed POST. It does **not** cover the node waiting for
that `open()` to appear in its pending pool — that is a separate budget
(`zs.mempool_poll_timeout`, default `5s`), spent *inside* request
handling after `Consume()` succeeds. The two are sequential, not the
same timer:

- `ticket_ttl` (from reserve, checked once at `Consume`) — *did the
  client come back with the POST in time?* Miss → `ticket_invalid`.
- `mempool_poll_timeout` (from the moment payment verification starts) —
  *now that the POST is here, how long do I poll my algod pool for the
  `open()` to show up?* Miss → `payment_verification_failed`.

So 5s is comfortable for `ticket_ttl`: it only has to bound how long a
client may sit between reserving and POSTing, not any on-chain step. It
is deliberately tight — an abandoned reserve (a client that never POSTs)
frees its slot in 5s rather than squatting `max_active_tickets`
capacity, so a flood of reserve-and-never-pay calls can't lock up a
node's slots for long. The TTL also bounds the replay-attack window —
how long an observed `ticket_id` stays live. Raise it only if a client
legitimately needs longer between reserving and POSTing. (Note the worst
case for a *consumed* ticket is additive: a client that POSTs at the TTL
edge with a missing `open()` holds its slot for up to
`ticket_ttl + mempool_poll_timeout` before the poll gives up.)

**What happens once the ticket is consumed**

The node holds the slot (`defer Release()`) until the handler exits.
TTL expiry after consume has no effect: a 5-minute streaming response on
a 5s TTL ticket runs to completion. The `[DONE]` sentinel, the signed
receipt, and the settlement-ledger entry are all written after the
stream ends regardless of when the ticket expired.

**Slot accounting drift for long-running requests**

The ticket store's sweep (`sweepExpiredLocked`) runs on every incoming
`Reserve()` call and removes all expired entries — including entries that
are consumed-and-inflight. A request running longer than `ticket_ttl`
has its slot freed by the next reserve sweep, making `max_active_tickets`
a **soft cap** for requests that exceed the TTL. In practice this means:

- For requests shorter than `ticket_ttl`: hard cap holds exactly.
- For requests longer than `ticket_ttl`: inflight count can temporarily
  exceed the cap under concurrent load.

Keep this in mind when sizing the LLM backend's parallel slots for
long streaming workloads.

**Settlement window interaction**

The signed `Ticket.ExpiresAt` is `reserve_time + expires_after`, where
`expires_after` is the per-model value or, when unset, the global
`zs.default_expires_after` (default **5m**) — **not** `ticket_ttl`. The
contract opens `refund_inactive` (and `settleLapsed`) only after
`Ticket.ExpiresAt + settlementGraceDefault`, where `settlementGraceDefault`
is the contract's own grace set at deploy. The operator must land its settle —
the proxy's co-signed atomic settle on the happy path, or the node's
standalone `settle()` — **before** that on-chain deadline, or the ticket
lapses, the payer is refunded in full, and the operator eats the compute.

The node fires its standalone `settle()` about `settlement_watchdog_seconds`
(default 30s) after the stream ends, so the budget you need is roughly:

```
default_expires_after  ≳  p99_inference_duration  +  ~30s watchdog  +  settle-landing margin
```

The contract grace adds further headroom on top. The 5m default comfortably
covers ordinary chat — including reasoning models that stream for a minute or
two. If a model's p99 generation runs longer than ~4 minutes, raise
`default_expires_after` globally (or set a per-model `expires_after`), exactly
as image / video models already do.

`settlement_lapse_grace_seconds` (default **300s**) is a separate, node-side
knob: the delay after `Ticket.ExpiresAt` before the driver force-finalizes a
pending operator claim via `settleLapsed()`. It must be ≥ the contract's
`settlementGraceDefault` so the driver doesn't fire before the contract will
accept the call. Don't confuse the two: `settlementGraceDefault` is the
**contract's** grace (default **100 seconds**, set at deploy via the bootstrap
`--settlementGrace` flag — seconds, not Algorand rounds), while
`settlement_lapse_grace_seconds` is the **node's** wait. The node default
(300s) comfortably satisfies `300 ≥ 100`. Coordinate with the contract operator
before changing the contract value — a mismatch breaks on-chain settlement.

### When a failed request still bills

A request that ends in an error almost always settles at **0** and refunds the
payer's escrow in full. The exception is narrow but worth knowing, because it is
the difference between eating compute and being paid for it.

The node splits on **who caused the failure**, not on what the client saw:

| Outcome | Billed | Why |
|---|---|---|
| **Your infrastructure failed** — the backend returned 429/502/503/504, or the connection died with no HTTP status at all | **0**, full refund | The caller did nothing wrong and could not have avoided it. A backend at its admission capacity is this case, which is why an over-large [`max_active_tickets`](#capacity--memory) costs a caller a request but never money. |
| **The request itself was refused** — a non-transient 4xx such as `context_length_exceeded` or a tool schema the backend rejected | **the work actually measured** | The request is what failed, and you really did run the iterations that got there. |
| **The client hung up** mid-stream | the work done | You produced output they walked away from; `settleLapsed` pays you after the grace. |

Two consequences:

- **A tool loop is where this is visible.** A single-shot request that is refused
  has done no billable work yet, so it settles at 0 either way. A tool loop that
  completed two rounds and is then refused on the third has two rounds of real,
  model-reported token usage — that is what gets billed. A capacity failure at
  the same point still bills 0.
- **You are never paid an estimate for a refusal.** Only usage the model itself
  reported is billable here; the node will not synthesize a token count from
  frames delivered. If your backend refuses a request without ever reporting
  usage, you eat it.

The second row exists to close a griefing vector: without it, a prompt built so
its accumulated tool results reliably blow the context on the third iteration
would collect two rounds of inference for free, every time.

One judgement call to be aware of: a **500** counts as "the request was refused"
and is billable, because a 500 is frequently a deterministic, caller-reproducible
provider bug rather than a transient outage. If your backend 500s from genuine
crashes, you will be billing callers for them — tell us and we will move it.

### Disputed (FROZEN) tickets — operator action required

A ticket freezes when the payer calls `protest()` on the escrow contract
over a receipt it disputes, or when the payer's half of `settle()` doesn't
match yours. A payer's SDK sends a mismatched half on purpose when your claim
is higher than the receipt your node signed. Neither you nor the payer can
settle, protest or refund a frozen ticket. The protocol admin resolves it
with `resolveFrozen`, which splits the escrow between your owner address and
the payer and deletes the box. When the settlement driver detects a
FROZEN ticket (either via its pre-flight read or because `settle()`
reverts with `ticket not settleable`), it logs a single ERROR line and
stops retrying:

```
settlement: ticket FROZEN (payer disputed); awaiting the protocol admin's resolveFrozen
  ticket_id=… node_claimed_microalgos=… onchain_pending_amount=…
  onchain_pending_by=… onchain_max_price=…
```

There is deliberately no `payer_addr` on this line — the payer's Algorand
address is a stable pseudonym a third-party log sink could accumulate against,
so `ticket_id` is the correlation key (it joins to the on-chain ticket box,
which is all arbitration needs).

Alert on this log message — it is the signal that a payer has disputed a
charge and the ticket can no longer settle on-chain. The line comes from
two paths, and both mark the ledger entry `failed`, with the revert in
`last_error` and a `payer_refund` of 0:

- On the settle path, the driver finds the ticket FROZEN before or as it
  posts your half of `settle()`.
- On the lapse path, your claim is already on chain and `settleLapsed()`
  reverts because the box is FROZEN. This is the usual path for a payer's
  over-claim freeze, which answers a claim you already posted.

`failed` here means the driver has nothing left to submit. You have not been
paid and the payer has not been refunded. The ledger entry does not change
again. Funds stay in escrow until the admin's `resolveFrozen` pays out the
split. The payout is recorded on chain, and your operator and node records
count it in `tickets_resolved_admin` and `total_resolved_usdc`. A frozen
entry's `last_error` names the revert (`ticket not settleable` or
`ticket not pending settle`), which tells it apart from one that ran out of
retries.

### Rate limiting (public-facing nodes)

The node ships with **rate limits on by default**: every public bucket
gets a healthy per-IP / per-account token-bucket throttle out of the
box, so a node exposed to the open internet is protected without any
YAML changes. `zs.max_active_tickets` still caps concurrent admitted
work; rate limits are the upstream defense that throttles abuse before
oracle work / ticket-store slots are even allocated.

Baseline defaults (applied when `rate_limits` is omitted, or per-field
when only some keys are set):

| Bucket | RPS | Burst | Covers |
|---|---|---|---|
| `reserve_per_ip` | 2 | 5 | `/v1/zs/reserve` by client IP — the most important bucket; allocates oracle work and a ticket-store slot before payment |
| `reserve_per_account` | 5 | 10 | `/v1/zs/reserve` by Algorand `payer_addr` — catches one funded account spraying reserve from many IPs. Skipped automatically when escrow is disabled or the request omits `payer_addr` |
| `llm_per_ip` | 5 | 20 | `/v1/chat/completions`, `/v1/responses` and `/v1/zs/settle-ack` — defense-in-depth on top of `max_active_tickets`; fires before envelope decrypt / ticket consumption |
| `discovery_per_ip` | 20 | 40 | `/v1/models`, `/v1/models/{id}`, `/v1/zs/details`, `/v1/zs/attestation` — loose because these are read-only |
| `idle_eviction` | — | — | `30m` — per-(bucket, key) entries reclaimed after this idle window |
| `max_keys` | — | — | `100000` — global cap across buckets; oldest entry by `lastSeen` evicted on overflow |

Each bucket is a token bucket: a caller idle for a while accrues credit
up to `burst`, then is capped at `rps` over sustained traffic.

To tune any of these, set just the keys you want to change — values not
specified inherit the baseline above (YAML merge on top of code-side
defaults):

```yaml
zs:
  rate_limits:
    llm_per_ip: { rps: 10, burst: 40 }   # everything else stays default
```

To fully express the defaults (useful for documentation / explicit
audits):

```yaml
zs:
  rate_limits:
    idle_eviction: "30m"
    max_keys: 100000

    reserve_per_ip:        { rps: 2,  burst: 5 }
    reserve_per_account:   { rps: 5,  burst: 10 }
    llm_per_ip:            { rps: 5,  burst: 20 }
    discovery_per_ip:      { rps: 20, burst: 40 }
```

`/healthz`, `/livez` and `/metrics` are always exempt — k8s readiness/liveness
probes and Prometheus scrapes routinely come from a single in-cluster IP. They
also bind to `server.private_listen` (default `127.0.0.1:9091`) by
default, so they're off the public listener entirely; aim probes and
scrapes at the private port.

Real client IP is extracted from `CF-Connecting-IP` (Cloudflare),
`X-Real-IP`, or rightmost `X-Forwarded-For` when present, falling back
to the TCP peer otherwise. No flag — operators behind a cloud LB get
correct per-IP limits with no configuration.

**Disabling the limiter.** Private deployments (private network, behind
an upstream limiter, or single-tenant) where the upstream layer or
trust boundary already provides the same defense can opt out
explicitly:

```yaml
zs:
  rate_limits:
    enabled: false
```

This is the only way to fully disable the limiter — omitting the
`rate_limits` block activates the defaults rather than turning rate limiting off.
To disable a single bucket while leaving the others active, set its `rps` or
`burst` to `0`:

```yaml
zs:
  rate_limits:
    reserve_per_account: { rps: 0, burst: 0 }   # disable just this bucket
```

When a request is throttled the node returns `HTTP 429` with a
`Retry-After: <seconds>` header and an OpenAI-shaped JSON body using
`code: rate_limited` (distinct from `no_capacity`, which is reserved
for the ticket-store cap).

### Operator ALGO float

Under the consensus-verified-operator design the operator's signing
account pays all per-request ALGO fees via Algorand fee pooling —
roughly `7,000 µALGO` per **paid** request on the typical happy path:
`2,000` at `open()` (the 2-txn group) and `5,000` at the atomic
`settle()` (2 co-signed txns + 3 USDC disbursement inners). The settle
fee is sized to the disbursements that actually fire, so a **free
model** costs `2,000` per request and a **failed inference** (billed 0,
refunded in full) `3,000`. The payer pays `0 µALGO` net on the happy
path. This is intentional — the operator already receives all settlement
proceeds in USDC and can size advertised rates to cover the ALGO
operating cost.

Practical implications:

- The signing account needs an active ALGO float, not just MBR for the
  operator box. Budget at least `5 ALGO routing floor + the account's
  minimum balance + (daily_request_volume × 7,000 µALGO) + several days of
  buffer`.
- USDC settlement income lands at the **owner** address, not the signing
  address, so float refills require an off-chain mechanism (DEX swap
  USDC→ALGO + transfer, or manual top-up) to move ALGO from owner to
  signing periodically.
- Proxies and clients stop sending inference requests to a node below the
  5 ALGO spendable floor (next paragraph), so a node rarely drains all the way
  to zero. It can between their balance reads: if it does, reserves keep
  succeeding (reserve is off-chain) but pre-signed open / settle txns fail at
  admission with insufficient balance, and the proxy retries with the next
  candidate operator.

**Proxies and clients stop sending inference requests to a node whose signing
account has less than 5 ALGO _spendable_** — the balance minus Algorand's
minimum balance (0.1 ALGO for a plain account). They read it from algod every
few minutes, so a node below that floor keeps running but receives no
inference requests until it is topped up. It still serves as a relay: relaying
costs the node no fees.

The node polls this balance for you so you don't have to watch it by hand:
the `zs.signing_balance` block (default: poll every `5m`, WARN below `10`
ALGO spendable) publishes spendable ALGO as `zs_signing_balance_algos` on
`/metrics`, emits a
`signing-address ALGO balance is low` WARN log when spendable drops below the
threshold, and logs an ERROR (`signing-address spendable ALGO is below the
routing floor`) when it drops under 5 ALGO — so you can alert on either and
refill before traffic stops. Keep `warn_below_algos` above 5, or the WARN
arrives only once routers have stopped sending requests; the node logs a
startup warning when it is at or below 5, and another when
`signing_balance.poll_interval` is `0`, since that turns both logs off.

The default gap between 10 and 5 ALGO covers roughly 700 paid requests. A busy
node can use that up within a single poll, so the WARN and the ERROR land
together. To get the WARN at least one poll ahead, set `warn_below_algos` to
at least `5 + (paid requests per second × poll_interval in seconds × 0.007)`
ALGO — about `5 + 2.1 × requests/s` at the default 5-minute poll — plus
whatever covers the time it takes you to refill.

This is **advisory and independent of the boot-time floor**: the node still
hard-refuses to start below 1 ALGO total (`verifySigningBalance`). The poller
runs for relay-only nodes too (they fee-pay ACME / ip_sync updates), without
the routing-floor ERROR. The 10 ALGO default exists to clear the routing
floor, which a relay-only node never faces, so a relay may lower
`warn_below_algos` to whatever float its ACME / ip_sync writes need. Set
`signing_balance.poll_interval: 0` to disable the poller.
See [`/metrics`](#metrics).

## Algorand wiring

### Network selection

```yaml
algod:
  network: "mainnet"               # localnet | testnet | mainnet
```

Setting `network` alone uses sensible default endpoints (Nodely for public
networks, `http://localhost:4001` for localnet). Override `endpoint` /
`token` for a private node or a paid algod tier. Token can also be set via
`NODE_ALGOD_TOKEN`.

### Algod must observe the mempool

Admission verifies the payer's `escrow.open()` app call via
`algod.PendingTransactionInformation(txid)` **before** the transaction is
confirmed on-chain. That requires the algod endpoint to actually see the
transaction in its mempool — if the node only learns about transactions
after they confirm, every reserve will fail with "transaction not found"
during the brief window between the payer submitting and the network
confirming.

Payers on proto 9.12 or later hand the `open()` group to your node and your
node submits it, so their requests are admitted on algod's answer to that
submit and need no pool lookup. The lookup above still applies to older
payers, and to a submit that times out or fails with a server error, where
the group may have been accepted anyway. The open-confirmation watchdog also
still polls this algod. So keep mempool observation on.

Algod's default for non-relay non-participation nodes is to **not**
subscribe to the transaction broadcast — they're API-serving followers and
skip mempool fetch to save bandwidth. That default is wrong for our use
case.

To satisfy the requirement, run the algod in one of these configurations:

1. **Public RPC provider** (Nodely, AlgoNode, etc.) — already configured to
   relay pending transactions. **Default recommendation; nothing to do.**
2. **Self-hosted relay node** — relays subscribe to the broadcast as part
   of their job.
3. **Self-hosted participation node** — participation nodes evaluate
   transactions and naturally see the mempool.
4. **Self-hosted non-relay non-participation node with
   `ForceFetchTransactions: true`** — set this in algod's
   `~/node/data/config.json` (copy `config.json.example` first if absent),
   then restart algod:

   ```json
   {
     "ForceFetchTransactions": true
   }
   ```

   This tells the algod to fetch and serve pending transactions even though
   it isn't relaying or participating. It's the right knob if you want a
   private API algod without running a full relay.

Verify with a manual mempool check after the algod is up:

```bash
# Submit any pending txn against the algod, then immediately:
curl -sH "X-Algo-API-Token: $TOKEN" \
  "$ALGOD/v2/transactions/pending/$TXID" | jq
```

You should get the txn body (with `"confirmed-round": 0` if not yet
confirmed). If you get `404 Transaction not found`, your algod is not
observing the mempool.

The only exception is a node running with `escrow_app_id: 0` — that
short-circuits `verifyPaymentGroup` entirely and the algod connection is
unused. See the warning in the next section before reaching for that.

### ZeroSignalEscrow app id

```yaml
zs:
  escrow_app_id: 123456789         # deployed ZeroSignalEscrow app id
```

Set this to the deployed ZeroSignalEscrow app id on your target network. Track
the canonical IDs in your team's source of truth (e.g. an `.env` file shared
with proxy and UI). The contracts repo's bootstrap CLI deploys the contract;
once deployed, every operator on that network points at the same app id.

`escrow_app_id: 0` is **not a production mode** — it is a test-isolation
hook. Three things keep a 0-mode node from being a real deployment: the
proxy refuses to start with `escrow_app_id == 0` (operator discovery is
on-chain, so it has to be a real app id), the on-chain operator registry
that proxies enumerate is keyed by that same app id (so no proxy or client
can find the node), and the `zs-node settlement` CLI refuses to run
without a non-zero app id (so the operator can never claim the USDC a payer
locks for it). The short-circuit exists so unit/integration tests can skip
on-chain admission without mocking algod; production nodes must set a real
app id.

### Operator addresses

At startup the node reads your payment (owner) address from the on-chain
operator box (using `operator_id`) and its signing address from its node box
(using `node_id`). You can set either in config:

```yaml
zs:
  operator_id: 42
  owner_addr: "ABC..."     # optional override
  signing_addr: "XYZ..."   # optional; must be the node's on-chain signing address
```

The node refuses to start if `signing_addr` is set and isn't your node's
on-chain signing address, or if the keystore doesn't hold the mnemonic for its
signing address.

### Operator stake escrow

Registering an operator on-chain (`createOperator`) escrows USDC collateral into
the contract — `$250` by default, plus `$25` per node past the first (so a
2-node operator escrows `$275`). USDC is dollar-pegged and 6-decimal, so the
configured dollar amount maps 1:1 to the escrowed micro-USDC — there's no oracle
conversion and no price drift. You get the USDC back when you tear down nodes
(`unregisterNode`) and the operator (`unregisterOperator`). The escrow amounts
are admin-configurable (`operatorStakeUsd6` / `nodeStakeUsd6`).

A protocol admin can **evict** a misbehaving operator (`evictOperator`), which
tombstones it (discovery hides it, `open()` reverts) and **slashes** a
percentage of its escrowed USDC, sent to the protocol treasury. This is an
admin moderation action; the remaining stake stays reclaimable.

### Self-eviction watchdog (on by default)

If **your** operator is removed on-chain — admin-evicted (and possibly
slashed), admin-unregistered, or voluntarily unregistered — the node should
stop rather than keep serving requests it can never settle. The watchdog
handles that; it's **on by default**:

```yaml
zs:
  self_eviction:
    enabled: true        # default true — exit if our operator is removed on chain
    #interval: "5m"      # how often to re-check our own operator box
    #threshold: 3        # consecutive "missing" reads before exiting
```

Every `interval` it reads your own operator box. After `threshold` consecutive
reads that come back **definitively absent** (a transient algod error is
treated as inconclusive and never counts), it logs an error and triggers a
graceful, **non-zero process exit**. Run the node under a supervisor (systemd
`Restart=`, Docker restart policy) so this surfaces loudly. Notes:

- **Requires `escrow_app_id` + `operator_id`.** With either unset the watchdog
  can't identify your box and stays idle.
- **It will crash-loop while you remain removed** — that's intentional (a loud
  alarm). To recover, re-register (`createOperator`, re-escrowing the stake), or
  set `self_eviction.enabled: false` to keep the node up (e.g. to keep serving
  relay/discovery) while you sort it out. (An admin can also `reinstateOperator`
  an evicted operator without a fresh registration.)
- The threshold rides out a chain reorg that rolls a deletion back, so a brief
  fork won't take your node down.
- Env overrides: `NODE_ZS_SELF_EVICTION_{ENABLED,INTERVAL,THRESHOLD}`.

## Run the node

### Systemd unit

The binary installs its own hardened unit — you don't hand-write it:

```bash
sudo zs-node install-service     # generates, enables, and starts the unit
sudo zs-node uninstall-service   # stop + disable + remove
```

On the first run it drops a `0600` secrets template at
`/etc/zerosignal/secrets.env` and stops so you can add your mnemonic; run it
again to install and start. Pass `--print` to inspect the generated unit
without installing it. (On macOS the same command installs a per-user launchd
agent instead — no `sudo`.) The unit it writes on Linux, equivalent if you
prefer to author it by hand:

```ini
# /etc/systemd/system/zs-node.service
# Generated by `zs-node install-service`. Re-run to regenerate.
[Unit]
Description=ZeroSignal node
Documentation=https://docs.zerosignal.ai/operators
After=network-online.target
Wants=network-online.target
# Bound a crash loop (e.g. a bad config): 5 restarts / 60s, then give up.
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
DynamicUser=yes
StateDirectory=zs-node
EnvironmentFile=/etc/zerosignal/secrets.env
ExecStart=/usr/local/bin/zs-node --config /etc/zerosignal/config.yaml
# Graceful stop: on SIGTERM the node stops accepting new work, then finishes the
# inference it already accepted. TimeoutStopSec must exceed the whole drain
# budget (drain_grace + drain_timeout + shutdown_timeout, default 350s) or
# systemd SIGKILLs it mid-drain. Raise it if you raise drain_timeout.
KillSignal=SIGTERM
TimeoutStopSec=400
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

`DynamicUser=yes` runs the node under a transient system user systemd allocates
at start (no `useradd`, no account to manage), and `StateDirectory=zs-node`
creates and owns `/var/lib/zs-node` for it — the one writable path under
`ProtectSystem=strict`, so point `settlement_db_path` there
(`/var/lib/zs-node/settlement.db`).

`/etc/zerosignal/secrets.env` is mode `0600` and contains:

```
OPERATOR_SIGNING_MNEMONIC=word1 word2 ... word25
NODE_LLM_OPENAI_API_KEY=sk-...
```

Manage the service the usual way:

```bash
sudo systemctl status zs-node
sudo journalctl -u zs-node -f
```

### Docker (production-ish)

```yaml
# /etc/zerosignal/docker-compose.yml
services:
  node:
    image: ghcr.io/txnlab/zs-node:latest   # or zs-node:local if you built it yourself
    restart: unless-stopped
    # Compose's default stop_grace_period is 10s — it SIGKILLs the node
    # mid-drain. Must cover drain_grace + drain_timeout + shutdown_timeout.
    # See "Graceful shutdown" below.
    stop_grace_period: 400s
    ports:
      - "127.0.0.1:9090:9090"
      - "127.0.0.1:9091:9091"   # /healthz + /livez + /metrics, host loopback only
    environment:
      NODE_SERVER_LISTEN: ":9090"
      NODE_SERVER_PRIVATE_LISTEN: ":9091"
      NODE_ZS_SETTLEMENT_DB_PATH: "/app/data/settlement.db"   # durable, inside the named volume
      OPERATOR_SIGNING_MNEMONIC: ${OPERATOR_SIGNING_MNEMONIC}
      NODE_LLM_OPENAI_API_KEY: ${NODE_LLM_OPENAI_API_KEY}
    volumes:
      - /etc/zerosignal/config.yaml:/app/config.yaml:ro
      - zs-node-data:/app/data
    command: ["--config", "/app/config.yaml"]

volumes:
  zs-node-data:
```

### Graceful shutdown

On SIGTERM the node **stops taking new work but always finishes the inference it
already accepted**. The stages and their config keys are covered in the
[configuration reference](#configuration) (`server.drain_grace` `20s`,
`server.drain_timeout` `5m`, `server.shutdown_timeout` `30s` — **350s total** by
default). This section is about making your deployment actually honor them.

**Every layer that can kill a connection has to be sized for the drain.** Getting
the supervisor right and the front door wrong buys nothing: the node dutifully
finishing a 4-minute stream is worthless if your load balancer severed the
connection it was streaming over 30 seconds in. The ordering rule is

```
node drain budget  <  front-door drain  <  platform kill deadline
```

#### 1. The supervisor

`zs-node install-service` already bakes this in (systemd `TimeoutStopSec=400`,
launchd `ExitTimeOut=400`; run `zs-node install-service --print` to inspect the
generated unit without installing it). Set it yourself only for a hand-written
unit or a container runtime — and note **every** default in the table below is
shorter than the node's 350s drain, most of them by an order of magnitude, so
none of this is optional:

| Runtime | Knob | Default | Set to |
|---|---|---|---|
| systemd | `TimeoutStopSec` | 90s | `400` |
| launchd | `ExitTimeOut` | ~20s (Apple documents it only as "system-defined") | `400` |
| `docker run` | `--stop-timeout` | **10s** | `400` |
| compose | `stop_grace_period` | **10s** | `400s` |
| Kubernetes | `terminationGracePeriodSeconds` | 30s | `400` |

Raise all of them if you raise `drain_timeout`.

#### 2. The front door

A reverse proxy or managed load balancer has its own connection-draining window,
and when a backend is removed it stops forwarding — cutting responses mid-stream
while the node is still draining. Size it to outlive the node's whole budget, and
**never stop or reload the front door before the node has finished draining**.

- **GKE Ingress** — `BackendConfig.connectionDraining.drainingTimeoutSec`.
  **Defaults to `0`, which disables connection draining outright**, so an unset
  BackendConfig drops in-flight requests the moment the backend leaves the pool.
  Max 3600. Also raise `BackendConfig.timeoutSec` — its **default is 30s**, far
  below any real streamed response.
- **AWS ALB** — target-group `deregistration_delay.timeout_seconds` (default
  300s), plus the idle timeout.
- **nginx** — `proxy_read_timeout`, and drain by removing the node from the
  upstream *before* stopping it.

This is distinct from the *idle*-timeout problem covered under
[Troubleshooting](#callers-see-502--504-from-your-cdn-ingress-or-load-balancer):
the keepalive (`server.sse_keepalive_interval`) handles a silent prefill, but no
keepalive helps if the front door has already deregistered the backend.

Corollary: **there is no point setting `drain_timeout` above whatever per-request
timeout fronts the node.** Waiting 8 minutes for a stream the LB cuts at 60s just
delays the shutdown.

#### 3. Probes — readiness on `/healthz`, liveness on `/livez`

Both live on the private listener (`server.private_listen`), so a probe must
target that port.

| Endpoint | While serving | While draining | Use for |
|---|---|---|---|
| `/healthz` | `200 {"status":"ok"}` | **`503 {"status":"draining","inflight_inference":N}`** | Readiness |
| `/livez` | `200 {"status":"ok"}` | **`200 {"status":"draining",…}`** | Liveness |

The `/healthz` 503 is the point — it's what pulls the node out of rotation at
stage 1, before the gap opens.

**Do not point a liveness probe at `/healthz`.** It reports unhealthy for the
entire drain, so a liveness probe on it makes your orchestrator restart the
container mid-drain — killing exactly the paid inference the drain exists to
protect. On a normal SIGTERM rollout the kubelet stops liveness probes once a Pod
is terminating, so this stays hidden. It is **not** hidden on a **self-initiated**
drain — when the node starts draining on its own because the operator was evicted
or unregistered on-chain, the Pod is not terminating, liveness keeps probing, and
at the probe defaults (`periodSeconds: 10`, `failureThreshold: 3`) the container
is restarted roughly **30 seconds** into a drain that was budgeted for 350.

On a node build that predates `/livez` it returns `404`, which fails a liveness
probe **every time, forever** — no `failureThreshold` survives that. On those
builds run **no** liveness probe at all; don't fall back to `/healthz`, which is
the failure mode this whole section is about.

#### 4. Managed Kubernetes caps the grace period regardless of your Pod spec

- **GKE Autopilot** limits `terminationGracePeriodSeconds` to **600s (10 min)**
  for regular Pods and **25 seconds** for **Spot** Pods, enforced during node
  upgrades no matter what the Pod spec says. A Spot Pod therefore **cannot** honor
  even the default 350s drain — **Spot is unsuitable for a serving node**.
- **Cluster autoscaler** force-terminates a node it can't drain gracefully within
  its own timeout. On GKE that is **1 hour** for 1.32.7-gke.1079000 or later and
  **10 minutes** before that, and it is **not configurable** (upstream OSS
  defaults to 600s via `--max-graceful-termination-sec`).
- So on **Autopilot** the whole budget has to fit under that 600s
  `terminationGracePeriodSeconds` cap, which is what bounds how large
  `drain_timeout` can usefully be there. On GKE Standard, EKS, or AKS the cap is
  whatever your own Pod spec and node-drain tooling allow — check rather than
  assume. To protect longer work from autoscaler eviction, annotate the Pod
  `cluster-autoscaler.kubernetes.io/safe-to-evict: "false"` (Autopilot
  "extended-duration Pods" — at least 7 days of protection from scale-down and
  node auto-upgrade; **not available for Spot Pods or Pods targeting custom
  compute classes**).

#### Worked example

A serving node sized for long streams, with every layer ordered correctly:

```yaml
# config.yaml → server:
drain_grace:      20s
drain_timeout:    8m    # 480s — longer than the 5m default
shutdown_timeout: 30s
#                 ----
# node total:     530s

# Pod spec:
terminationGracePeriodSeconds: 600      # Autopilot ceiling; 70s of headroom

# GKE BackendConfig:
connectionDraining:
  drainingTimeoutSec: 540               # outlives the node's drain
timeoutSec: 600                         # ≥ any single streamed response

# Pod annotations:
cluster-autoscaler.kubernetes.io/safe-to-evict: "false"   # extended-duration Pod

# Probes. NOTE the bind override: private_listen defaults to 127.0.0.1:9091,
# and a kubelet httpGet probe dials the POD IP, not loopback-in-container — so
# with the default both probes get "connection refused", the Pod never goes
# Ready, and the liveness failures restart it in a loop.
env:
  - name: NODE_SERVER_PRIVATE_LISTEN
    value: ":9091"
readinessProbe: { httpGet: { path: /healthz, port: 9091 } }
livenessProbe:  { httpGet: { path: /livez,   port: 9091 } }
```

The ordering that encodes: **530 < 540 < 600**. The node finishes first, the load
balancer outlives it, and the kubelet's ceiling is above both.

Binding the private listener to `:9091` only exposes it inside the Pod's network
namespace — keep it off your Service and Ingress so `/metrics` stays unreachable
from outside the cluster.

### Serving HTTPS

The node is meant to serve HTTPS itself and face clients directly — prefer a
mode where nothing sits in front of it. Three modes under `server.tls.mode`:

- `acme` (**recommended**) — provision and renew a Let's Encrypt cert
  automatically using the DNS-01 challenge, solved against the operator's NFD on
  chain (the node's only DNS provider); see "ACME via NFD" below for the
  prerequisites. Bind a public port and the node handles TLS end to end.
- `manual` — point at an existing cert + key on disk. Operators that already
  manage certs centrally (an internal CA, certbot, etc.) use this. The node loads
  the pair at startup; rotate by replacing the files and restarting.
- `off` (default) — plain HTTP. Appropriate only behind a **single** TLS reverse
  proxy (Caddy, nginx, traefik) fronting this **one** node. Do **not** place a
  load balancer that fans requests across multiple instances of the same node id
  in front of it — see the scaling warning under "Networking" above.

Manual mode:

```yaml
server:
  listen: ":9443"
  tls:
    mode: manual
    manual:
      cert_path: /etc/zerosignal/tls/fullchain.pem
      key_path:  /etc/zerosignal/tls/privkey.pem
```

ACME mode:

```yaml
server:
  listen: ":443"
  tls:
    mode: acme
    acme:
      cache_dir: /var/lib/zs-node/tls-cache  # writable, persists account + certs
      # email is optional — when omitted it defaults to
      # operator_<operator_id>@algo.xyz on mainnet (operator_<operator_id>@dotalgo.io
      # on testnet). It's only the Let's Encrypt account contact and need not be
      # deliverable. Set it explicitly only to receive cert-expiry notices.
      # email:   "ops@example.com"
      # domains is optional — when omitted, the node resolves the
      # operator's NFD on chain at startup and uses its public-suffix
      # apex (e.g. patrick.algo.xyz on mainnet, patrick.dotalgo.io on
      # testnet). Set explicitly only for subdomains / SANs.
      # domains: ["node.example.com"]
      # optional: directory_url defaults to Let's Encrypt production;
      # the staging endpoint is useful for testing the wiring without
      # burning rate-limit quota:
      # directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory"
      # propagation_delay forces the solver to wait this long after writing
      # the TXT record before polling for visibility. Defaults to 30s, which
      # gives the NFD-backed DNS path time for chain confirm → NFD indexer
      # rescan → authoritative DNS zone refresh before any recursive
      # resolver in the path can cache an NXDOMAIN against the new record.
      # propagation_delay: 30s
      # propagation_timeout: 6m
```

Equivalent env vars override YAML: `NODE_SERVER_TLS_MODE`,
`NODE_SERVER_TLS_MANUAL_CERT_PATH`, `NODE_SERVER_TLS_MANUAL_KEY_PATH`,
`NODE_SERVER_TLS_ACME_DOMAINS` (comma-separated), `NODE_SERVER_TLS_ACME_EMAIL`,
`NODE_SERVER_TLS_ACME_CACHE_DIR`, `NODE_SERVER_TLS_ACME_DIRECTORY_URL`,
`NODE_SERVER_TLS_ACME_PROPAGATION_DELAY`, `NODE_SERVER_TLS_ACME_PROPAGATION_TIMEOUT`.

The private listener (`/healthz`, `/livez`, `/metrics`) is never wrapped in TLS —
it's loopback-only by default and ops tooling expects plaintext.

#### ACME via NFD

ACME mode solves the DNS-01 challenge by writing `_acme-challenge` TXT
records into the operator's NFD `u.dns` field. The keystore signing key
(already used for ticket signing) authorizes the on-chain update. NFD
is the only DNS provider — there's no other knob.

NFD names are exposed under a public DNS suffix per network:

| Network    | NFD `patrick.algo` reachable as | Behavior |
|------------|---------------------------------|----------|
| `localnet` | n/a                             | ACME mode refused at boot |
| `testnet`  | `patrick.dotalgo.io`            | enabled |
| `mainnet`  | `patrick.algo.xyz`              | enabled |

Sub-NFDs (e.g. `node.patrick.algo`) follow the same pattern.

#### How clients find an operator

Host:port discovery does **not** go through DNS — the operator URL
on chain (in the operator box) is the source of truth. Clients of
all kinds (proxy, UI, CLI) follow the same path:

1. Read the operator box from algod → get the URL field
   (e.g. `https://patrick.algo.xyz:15678`).
2. Resolve the hostname via DNS (the apex A record in u.dns).
3. Connect to the resolved IP on the URL's port; TLS handshake
   uses SNI = the URL's hostname so the cert validates.

That keeps u.dns minimal: a single A record is all the node ever
needs — at the apex by default, or under a subdomain label (see
below). The URL on chain owns the port — never duplicate it into a
DNS record (avoids drift between two sources of truth).

The "every user runs their own node, talked to by a public web UI"
model falls out for free: set the A record to `127.0.0.1` and DNS
resolution returns 127.0.0.1 globally, so each user's browser hits
its own loopback while the cert (issued for the public hostname via
DNS-01) still validates.

#### Apex vs. a subdomain (`zs.nfd_record_name`)

By default the node publishes itself at the NFD's public-suffix
**apex**: own NFD `base.algo`, and the node is reachable at
`base.algo.xyz`. To be reachable at `node1.base.algo.xyz` you have
two options:

- **Own a segment NFD** `node1.base.algo` (a separate on-chain NFD)
  and point the operator at it — the node then publishes the apex of
  that segment NFD. This is the default behavior with
  `nfd_record_name` left empty.
- **Publish a subdomain record under the parent NFD.** Own only
  `base.algo` and set `zs.nfd_record_name: node1`. The node writes
  a named `A`/`AAAA` record `node1` inside `base.algo`'s `u.dns`, so
  `node1.base.algo.xyz` resolves with **no segment NFD**. The ACME
  cert domain and the on-chain operator URL both become
  `node1.base.algo.xyz` automatically.

The value is a bare DNS label (e.g. `node1`, or a dotted
`api.node1` for a deeper name) — lowercase letters, digits, and
internal hyphens. It's node-local config (env:
`NODE_ZS_NFD_RECORD_NAME`); the on-chain operator URL is *derived
from* it, never the other way round. A long label eats into the
248-byte operator-URL ceiling, so keep it short.

Switching an existing node from apex to a label (or back) leaves the
old record behind — `ip_sync` only manages the record it's configured
for and never deletes co-resident entries. After migrating, remove the
stale one yourself, e.g. `zs-node nfd-dns delete --name=@ --type=a`
(and `--type=aaaa` if you published v6).

Prerequisites:

- `algod.network` is `testnet` or `mainnet`.
- `zs.nfd_app_id` set, or `zs.escrow_app_id` set so the node can
  populate the operator box's NFD app id at startup. ACME mode fails
  fast at boot if neither path produces a non-zero NFD app id.
- The keystore holds the NFD owner's signing key (this is the same
  signing address used for ticket / receipt signing).

The NFD service inherits its network from `algod.network`; the only
optional knob is `zs.nfd.api_url` (override the default endpoint —
useful for tests or for an algod on localnet talking to a public NFD
API). `domains` is optional — when omitted, the node resolves the
operator's NFD on chain at startup and defaults to its public-suffix
apex (e.g. `patrick.algo.xyz` on mainnet, `patrick.dotalgo.io` on
testnet). Set `domains` explicitly only to cover subdomains or
additional SANs (e.g. `domains: ["node.patrick.algo.xyz"]`).

Bootstrap the A record once at provisioning. The `nfd-dns` admin
subcommand reuses the same config and keystore the daemon does, so
it works against testnet or mainnet without extra plumbing. For the
single A record the daemon needs, `set-apex` is the one-shot:

```bash
# Public node — auto-detect this machine's public IP and write A:
zs-node nfd-dns set-apex auto

# Subdomain (RR mode, matches zs.nfd_record_name) — write A under
# the "node1" label inside the parent NFD's u.dns:
zs-node nfd-dns set-apex --name=node1 auto

# Loopback model (each user runs their own node, public UI talks
# back to localhost) — writes A 127.0.0.1:
zs-node nfd-dns set-apex localhost

# Explicit IP (skip the echo-service round trip):
zs-node nfd-dns set-apex 203.0.113.1

# Confirm and clean up:
zs-node nfd-dns list
zs-node nfd-dns delete --name=@ --type=a
```

`--name` defaults to `@` (apex); pass a label (e.g. `--name=node1`)
to seed the same subdomain record the `ip_sync` loop maintains when
`zs.nfd_record_name` is set — useful for pre-seeding before you
enable the loop.

`set-apex` figures out the right RR type from the address family
(IPv4 → `A`, IPv6 → `AAAA`) and uses a 60s TTL by default
(`--ttl=SECONDS` to override) — the same default as the `ip_sync`
daemon's `ttl`, since the one-shot seeds the very record that loop goes
on to maintain. Raise it with `--ttl` if you're seeding a box whose
address really is static and you'd rather cut DNS query volume. `auto`
queries
`https://api64.ipify.org` to learn the public IP — useful when
provisioning from a host whose outbound IP isn't obvious. If
auto-detection fails (echo service down, weird egress NAT), fall
back to the explicit-IP form.

The lower-level `set` / `delete` are still there for any other RR
type, or for multi-value records:

```bash
# Multi-value TXT (rare; the daemon manages _acme-challenge itself):
zs-node nfd-dns set --name=_acme-challenge --type=txt \
    --rrdata=tok-a --rrdata=tok-b --ttl=60
```

`set` is upsert: if `(name, type)` already exists, additional
`--rrdata` values are appended. `delete` without `--rrdata` removes
the entire `(name, type)` entry; with `--rrdata` it removes just
that value (and drops the entry if the value list empties). All
operations are read-modify-write, so manually-set records (and the
records the daemon's ACME flow writes) survive across calls.

Each NFD update is an on-chain transaction (small ALGO fee, ~5s
confirmation). ACME issuance writes a TXT record and removes it
after validation, so each cert renewal costs two updates.

### Auto-syncing the A / AAAA record and operator URL

`nfd-dns set-apex auto` is a one-shot. If the node's public IP later
changes — re-deployed onto a different host, dynamic-IP residential
link, cloud instance restarted onto a fresh ephemeral address — the
published record (apex, or the `zs.nfd_record_name` label) goes
stale and clients can't reach the node until you re-run the command. Similarly, the operator's on-chain `baseUrl` (the
URL the proxy uses to route sealed requests to your node) is set once
at registration and can drift from reality if you change ports or
re-register your NFD under a new name.

The daemon ships an opt-in background loop that handles both for you.
Detection mechanism for the IP side is identical to `set-apex auto`
(`https://api64.ipify.org` over an IPv4-pinned and/or IPv6-pinned
dialer); the URL side derives the canonical
`https://<nfd-public-suffix>:<port>` from `algod.network`, the operator
NFD on chain, and `server.listen`. The loop only writes when something
has actually drifted, so steady-state ticks cost one HTTP probe per
active family plus one box read for the URL and zero on-chain
transactions.

```yaml
server:
  tls:
    mode: acme   # or manual; ip_sync is ignored when mode=off
    ip_sync:
      enabled: true       # default false
      # ipv4 / ipv6: omit for auto-detect (the default); false to never
      # publish that family; true to require it.
      # ipv4: true
      # ipv6: true
      interval: 1m        # default 1m, which is also the minimum
      ttl: 1m             # record TTL, default 1m
      url:
        enabled: true     # default true — set false to manage the node's baseUrl manually
```

`ipv4` and `ipv6` are tri-state:

- **omitted (the default for both)** — auto-detect. Every tick probes
  both families and publishes `A` and/or `AAAA` for whichever the host
  actually has a public address on. A family with no public address is
  the normal case (a v4-only host has no public v6) and is logged at
  debug, not warn — so `ip_sync: {enabled: true}` with nothing else
  "just publishes whatever I have".
- **`false`** — never probe or publish records for that family.
- **`true`** — require it. The operator asserts the host has a public
  address on this family, so a sustained detect failure is treated as a
  misconfiguration and logged at warn (once, on the healthy→failing
  transition; deduped to debug thereafter).

Setting `ip_sync.enabled` with *both* families explicitly `false` is a
config error — the daemon refuses to start. When both families drift in
the same tick the A and AAAA changes fold into a single `u.dns` update,
so dual-stack reconcile costs the same on-chain budget as single-family
reconcile.

**Why `ttl` defaults to `1m`.** The TTL is what resolvers are allowed to
cache, so it sets your worst-case downtime after the address moves:
clients keep dialing the old IP for up to `ttl` *after* the loop has
already published the new one. Defaulting it to the tick `interval`
means detection latency, not cache staleness, is the thing that bounds
recovery — which is the whole reason you enabled `ip_sync`. At `1m`/`1m`
that worst case is roughly two minutes. Raise both only if your address
is in practice static (then you probably don't need this loop) and you
want to shave DNS query volume; you can't go lower, since `1m` is also
the `interval` floor the validator enforces. Note that the cost of the
tighter cadence is per-tick work, not on-chain spend: an unchanged
address submits no transaction, so steady state stays free — what a
shorter `interval` buys more of is one `api64.ipify.org` probe per
active family and, with URL reconcile on, one algod box read. The
`nfd-dns set-apex` one-shot seeds the same `60`s by default, so a
seeded record and a loop-maintained one agree out of the box. Note that
the TTL is part of what the loop reconciles: after upgrading to a build
with a different default — or after seeding with an explicit `--ttl` the
loop disagrees with — the **first tick rewrites the record** to carry
the loop's TTL even though the IP hasn't changed. That's one extra
`u.dns` update, once, then back to zero-transaction steady state.

Env-var equivalents:

- `NODE_SERVER_TLS_IP_SYNC_ENABLED` (`true`/`false`)
- `NODE_SERVER_TLS_IP_SYNC_IPV4` (`true`/`false`)
- `NODE_SERVER_TLS_IP_SYNC_IPV6` (`true`/`false`)
- `NODE_SERVER_TLS_IP_SYNC_INTERVAL` (Go duration string — `1m`, `5m`, `1h`)
- `NODE_SERVER_TLS_IP_SYNC_TTL` (same)
- `NODE_SERVER_TLS_IP_SYNC_URL_ENABLED` (`true`/`false`; defaults to `true` when `ip_sync.enabled: true`)

Preconditions enforced at startup:

- `tls.mode` must be `manual` or `acme` — clients only reach the node
  by NFD-derived FQDN when TLS is terminating in-process.
- `algod.network` must be `testnet` or `mainnet` — localnet has no
  public DNS suffix.
- The operator must be registered on chain with an NFD; the node
  resolves `nfd_app_id` from the operator box at startup.
- `ipv4` and `ipv6` cannot both be `false` (they default to
  auto-detect, so this only bites if you explicitly disabled both).
- URL reconcile only (default-on): `tls.mode` must be `acme` (manual
  certs can't bind the NFD apex the canonical URL points at), and
  `zs.escrow_app_id` must be set. Set `ip_sync.url.enabled: false`
  to skip these and keep managing `baseUrl` out of band.

Each detected IP change submits one `u.dns` update signed by the NFD
owner (small ALGO fee, ~5s confirmation). The loop only manages the
`A` and `AAAA` entries at the record it owns (the apex, or the
`zs.nfd_record_name` label) — co-resident records (other names,
SRV, TXT, …) are left untouched.

**URL reconcile** keeps the on-chain `NodeRecord.baseUrl` (the URL the
proxy uses to route sealed requests to you) in step with
`https://<host>:<port>`, derived from the same `nfd_app_id` the daemon
already loads, the `algod.network` public DNS suffix (e.g.
`patrick.dotalgo.io` on testnet, `patrick.algo.xyz` on mainnet) —
prefixed with the `zs.nfd_record_name` label when set
(`node1.patrick.algo.xyz`) — and the port component of `server.listen`. Each tick that detects drift
submits one `updateNodeUrl` call signed by your **hot signing key**
(already in the keystore for ticket signing — the cold owner key is
not required, the contract authorizes either the operator owner or the
node's signing key for the URL update). The URL lives on the *node*
box, keyed by `(operator_id, node_id)`, so each node reconciles its own
and they never contend. Steady-state ticks are box-read-only and free
of on-chain transactions.

Set `ip_sync.url.enabled: false` when you front the node with a CDN
or external reverse proxy whose public port differs from the node's
own `server.listen` port — the loop publishes the listen port verbatim,
so the canonical URL would otherwise advertise an unreachable endpoint.
In that case, manage `baseUrl` from the operator dashboard's
"Update operator" form (<https://operator.zerosignal.ai/>) instead.

For one-shot use, the same family selection is exposed on the CLI:

```bash
zs-node nfd-dns set-apex --ip-version=both auto
```

Valid `--ip-version` values are `v4` (default), `v6`, and `both`.

## Verify the install

After starting:

1. **Health** — `/healthz` (readiness) and `/livez` (liveness) live on the
   private listener (`server.private_listen`, default `127.0.0.1:9091`):

   ```bash
   curl -fsS http://127.0.0.1:9091/healthz
   curl -fsS http://127.0.0.1:9091/livez
   ```

   Both return `{"status":"ok"}` on a serving node. They diverge only during a
   drain — see [Graceful shutdown](#graceful-shutdown).

2. **Operator self-description** — confirms identity, models, pricing,
   oracle health are all wired up:

   ```bash
   curl -fsS http://127.0.0.1:9090/v1/zs/details | jq
   ```

   Look for: correct `operator_id`, your `owner_addr` and
   `signing_addr`, a signed `ephemeral_age_pubkey` / `ephemeral_sig_v2`
   block, your model list with `input_rate_usd_per_1m` /
   `output_rate_usd_per_1m` matching config, and `"oracle_healthy": true`.

   The payload also carries `config_hash` — a `sha256:<hex>` fingerprint
   of your node's **policy** config (the rate card, model
   capabilities, built-in tools, rate limits, minimum charge, oracle
   source, and relay mode). It deliberately ignores
   deployment- and identity-specific settings (listen address, file
   paths, `operator_id`, addresses, secrets, and pure tuning knobs), so
   two nodes running the *same policy* advertise the *same*
   `config_hash` regardless of where they run — and the value changes
   the moment you edit a policy field. Note it fingerprints your
   *declared* policy, not the currently-reachable model list: if your
   upstream goes unavailable the models endpoint advertises nothing, but
   `config_hash` is unchanged. Use it to confirm a fleet is
   uniformly configured (`jq -r .config_hash` across nodes should match)
   or to detect that a node's policy drifted after a config edit. It's
   advisory only — nothing on the wire is gated on it.

   It fingerprints your **rate card and tool roster**, not your
   resource budgets: knobs that exist to fit a node to its hardware —
   `builtin_tools.web_read.max_download`, for instance — are excluded,
   so a small VM and a large one running the same catalogue at the same
   prices still agree. Compare across nodes on the **same release**,
   though: a release that changes the fingerprinted field set changes
   every node's value, and nothing on the wire distinguishes that from
   an edit you made.

3. **Models endpoint:**

   ```bash
   curl -fsS http://127.0.0.1:9090/v1/models | jq
   ```

4. **End-to-end smoke**: the node only accepts sealed envelopes admitted via
   a reserve ticket — there is no plaintext-curl smoke. Drive a request
   through the proxy + TUI (or any encrypted-envelope client) instead. A
   plaintext POST to `/v1/chat/completions` should return 400 `bad_envelope`
   with a message referencing the required `application/vnd.zs+json`
   content-type — useful as a negative check that the envelope-only gate is
   live.

5. **Llama.cpp child** (if `provider: "local"`): the node logs
   `llama-server ready` and a `llama-server slot config` line. `nvidia-smi`
   should show the child holding VRAM.

## Diagnose with `zs-node doctor`

`zs-node doctor` automates the checks above and adds the ones you can't do with
`curl`. Where `zs-node init` *writes* a config, `doctor` *checks the one you
already have* — it re-runs the same backend interrogation against your real
`config.yaml` and reports where the two disagree. Run it after a backend
upgrade, after editing your model catalog, and any time a client reports
something you can't reproduce.

```bash
zs-node doctor                                   # the full exam
zs-node doctor --models=glm-4.6 --trace=/tmp/d.jsonl
zs-node doctor --base-url=http://vllm:8000/v1 --no-chain
zs-node doctor --json --strict                   # CI
```

Three sections, and a fourth when `tee.upstream_attestation` is set:

- **Config** — loads your file with the daemon's own loader, then checks what
  fails at startup: the upstream API key, the `base_url` shape, the identity
  gate, pricing, `debug_dump_errors`, `enforce_input_budget`, and any `NODE_*`
  variable that overrides the file at runtime.
- **Backend** — fingerprints the runtime, probes the endpoint matrix (including
  whether streaming reports usage, which the node hard-requires at boot — this
  predicts the `VerifyUsageReporting` startup failure), and probes each
  configured model for tool calling, reasoning, vision and cached tokens. On
  xAI it also reads each model's test completion for the two headers the node
  refuses on, `x-zero-data-retention` and `x-watermark`, and fails where the
  node would refuse to start. A run that sends no completions (a passive run,
  or a declined probe cost) can't see them, and warns. It also sends the
  node's startup `/v1/responses` check, for the same models (every text model
  in `zs.models`, listed by the backend or not) and within the same 20 seconds,
  and fails, naming the model, where the node would refuse to start without
  `translate_responses_to_chat`. The check spends no tokens, so a passive run
  sends it too; only `--probe=none` skips it, with a warning.
- **Upstream attestation** — runs the appraisal of your attested upstream that
  the node runs before it serves (see [`tee.md`](./tee.md)), with the same
  policy, and fails wherever the node would refuse to start.
- **Chain** — operator and node records, keystore signing key, signer ALGO
  float, owner USDC opt-in, on-chain `baseUrl` vs your listen port, and whether
  the port is free. Skip it with `--no-chain`.

### The config-vs-backend comparison

This is what `doctor` gives you that nothing else does. A model declared
`context.tool_use: true` whose backend rejects `tools[]` serves a 4xx to every
tool-using client, and **nothing in the node's logs says so** — from the node's
point of view it faithfully advertised what you told it. The same applies to a
`reasoning.allowed_efforts` tier your backend rejects (the node forwards it as
`reasoning_effort`, so the client gets a 400), a `max_input_images` above the
backend's real cap, and `context.input_modalities` claiming image input the
backend refuses. Over-declaring is reported as a failure; under-declaring — the
node withholding a capability it has — is a warning.

Two capability pairs are reported **separately**, because collapsing either one
produces a wrong answer:

- *tools accepted* vs *tool calls emitted*. A vLLM whose `--tool-call-parser`
  doesn't match the chat template accepts the request and never returns a call.
- *reasoning emitted* vs *reasoning_effort accepted*. Plenty of runtimes emit
  reasoning natively while rejecting the `reasoning_effort` field outright.

An `allowed_efforts` tier splits the same way, into a failure and a warning:

- **rejected** (a failure). The probe sent that tier and the backend refused it,
  so a client that selects it gets a 400.
- **not documented** (a warning). The effort ladder is bounded by the model's
  models.dev card, so a tier the card doesn't list was never sent — nothing
  observed a rejection. The likelier reading is that the backend accepts it and
  ignores it, which costs your users a setting that changes nothing. xAI does
  exactly this with `minimal` and `xhigh` on `grok-4.5`, and a config generated
  before the ladder was bounded to the card carries both. Trim them, or keep
  them if you know your deployment honors them — config always wins.

### When a model has no capability rows at all

A model whose plain completion never came back gets a single **chat completions**
warning instead of a capability block, quoting what happened — an `HTTP 500` from
a crashed runtime or a reverse proxy, or a dropped connection with no status at
all. It means the model's capabilities are *unknown*, not absent; nothing about
it was recorded and nothing about it is being claimed.

Treat it as a report on the backend, not on the model. The usual cause is a
runtime that OOM'd part-way through the run: its metadata endpoints keep
answering while inference stops, so `doctor` reaches every model and gets nothing
back from some of them. When *every* probed model fails that way, `doctor` says
so once, as a Backend failure, rather than repeating itself per model. Check the
backend's own logs and re-run once it is serving.

Under `--strict` these warnings exit 1, which is what you want in CI: a run
against a half-dead backend should not report a clean bill of health.

### Sizing checks

`doctor` also reports the resolved `context_window` and `max_output_tokens` per
model, and flags two problems with the output ceiling:

- **not set** (a warning). This is the common case, including a model with no
  `context:` block at all. See [the Sizing step](#the-sizing-step) for what an
  absent ceiling costs; the hint names a concrete value to set.
- **at or above `context_window`** (a failure). A reservation covers input plus
  output, so no request with a non-empty prompt can fit and your node is never
  selected for that model. It loads, advertises the model, and serves nobody.
  Checked against whichever window the node actually advertises — the one you
  declared, or the one discovered from the backend when you didn't. The daemon
  warns about this at startup too, but only from the config file, so it misses
  the discovered-window case that `doctor` catches.

### Choosing `translate_responses_to_chat`

`doctor` settles this empirically. It runs the same two-turn tool conversation
twice — once against native `POST /v1/responses`, once through the node's own
responses-to-chat translator — and recommends the setting that actually
completed. Turn 2 resubmits the tool result, which is where a strict upstream
rejects the translated message shape, so this answers a question "does
`/v1/responses` return 200" cannot. It costs up to 6 small requests and needs a
tool-capable model; `--no-ab` skips it, `--ab-model=ID` picks the model.

The setting only applies to the OpenAI-compatible providers
(`openai_passthrough`, `lmstudio`, `llamacpp`, `kronk`). On `provider: local`
and `provider: vertexai` the node always emulates `/v1/responses` — those
upstreams don't serve one — so the setting does nothing there, and `doctor`
reports that rather than recommending a change.

### Raw traces

`--trace=PATH` writes every HTTP exchange as JSONL — one object per line with
the probe step, the model, the method and URL, the status, the latency, and the
**full request and response bodies**, SSE framing intact:

```bash
zs-node doctor --trace=/tmp/doctor.jsonl
jq -r '"\(.seq) \(.step) \(.status)"' /tmp/doctor.jsonl
jq -c 'select(.step|startswith("tool_use")) | {step,status,response_body}' /tmp/doctor.jsonl
```

Steps are a fixed vocabulary — `base.resolve`, `fingerprint.*`, `discovery`,
`endpoints.*`, `model.basic`, `tool_use.required`, `tool_use.auto`, `vision`,
`image_cap`, `reasoning.baseline`, `reasoning.effort.*`, `cached_tokens`,
`max_output`, `ab.native.turn1`, `ab.translated.turn2` — so a trace is
greppable. `seq` orders the *write*; models are probed concurrently, so sort on
`ts` or pass `--models=<one-id>` for a serial trace.

Credentials are redacted, and everything the probe sends is synthetic (a fixed
`"hi"` prompt, a synthetic tool schema, a 32×32 test image), so a trace carries
no prompts or completions from your users. It does carry your backend URL and the upstream's
error text; the file is written `0600`. `zs-node init --trace=PATH` produces the
same thing during first-time generation.

### Cost and exit codes

Against a non-local backend the probe costs a few small requests per model, so it
asks first. `--yes` skips the prompt, `--probe=passive` skips the inference requests,
and a non-interactive shell without `--yes` falls back to passive rather than failing.

`--probe=passive` skips the *probes*, not the exam. The rows whose evidence is an
inference request — tool acceptance, tool-call emission, reasoning, image input —
are withheld, because there is nothing behind them. Everything the backend's own
metadata can answer still runs and still counts toward the exit code: the sizing
comparison against `context.context_window` / `context.max_output_tokens`, the
`max_active_tickets` capacity check, and every configured model the backend does
not advertise. **So a passive run can exit `1`** — if you have a CI job that runs
without `--yes` against a metered backend, it has been falling back to passive and
reporting "All checks passed." for comparisons it was not computing.

Unlike `zs-proxy doctor`, the node's exit code is meaningful so you can script
it: `0` every check passed (warnings allowed), `1` at least one failure, `2` a
usage error or a config that wouldn't load. `--strict` promotes warnings to
failures.

In `--json`, every row in the Models section carries a `model` field naming the
model it is about, so you can group without parsing the label:

```bash
zs-node doctor --json | jq -r '
  .sections[] | select(.name=="Models") | .checks[]
  | select(.status!="ok") | "\(.model)\t\(.label)\t\(.status)"'
```

The Models table used to fake that grouping instead — one synthetic always-`ok`
row per model, followed by children whose labels were padded with two leading
spaces. Both are gone. If you have a script that keys off the padding, or that
counts the per-model row as a passing check, update it: labels are now unpadded
and every row reports a status it actually established.

## Monitoring

### `/metrics`

Prometheus exposition on `GET /metrics`. Bound to the private listener
(`server.private_listen`, default `127.0.0.1:9091`) — point your
scrape config at that port, not the public one. The split also means
you don't need an ingress allowlist to keep `/metrics` non-public; the
listener binding does it.

Key metrics:

| Metric | Type | Meaning |
|---|---|---|
| `zs_provider_healthy` | Gauge | `1` when the upstream LLM backend is reachable, `0` when it's down (after `llm.health_check.failure_threshold` consecutive probe failures) or not yet probed. While `0` the node advertises no models on `/v1/zs/details` and 503s `/v1/zs/reserve` — alert on a sustained `0`. |
| `zs_provider_discovered_models` | Gauge | Number of models the most recent successful upstream probe found in the backend's **own** model listing (e.g. `/v1/models`) — a raw, unfiltered upstream count; `0` while the backend is unavailable. This is **not** how many models the node serves — see `zs_advertised_models` for that. Third-party OpenAI-compatible upstreams frequently ship an incomplete `/v1/models` (z.ai is the canonical case), so this can undercount; it can also overcount if the upstream lists models the operator never priced. |
| `zs_advertised_models` | Gauge | Number of text models the node actually advertises on `/v1/zs/details` and `/v1/models` right now — operator-priced `zs.models` entries gated by backend reachability and the provenance gate, plus any `default_pricing`-eligible upstream-discovered ids. This is the count operators actually want to dashboard/alert on for "how many models am I serving." |
| `zs_image_provider_healthy` | Gauge | Image-backend (ComfyUI / Comfy Cloud) twin of `zs_provider_healthy`. Only present when `image_llm.provider` is configured. Independent of the text gauge — a mixed node can have one backend down while the other is healthy. |
| `zs_image_provider_discovered_models` | Gauge | Image-backend twin of `zs_provider_discovered_models` — the image backend's raw, unfiltered upstream probe count, not the node's served image catalog (see `zs_image_advertised_models`). Only present when `image_llm.provider` is configured. |
| `zs_image_advertised_models` | Gauge | Image-backend twin of `zs_advertised_models` — number of image-route models (`serves_image_gen` or `serves_image_edit`) currently advertised. |
| `zs_signing_balance_algos` | Gauge | Hot **signing**-address **spendable** ALGO (balance minus Algorand's minimum balance) from the most recent successful poll (every `zs.signing_balance.poll_interval`, default 5m). The signing address fee-pays every txn the node submits (settlement, ACME DNS-01, ip_sync). Proxies and clients compare this figure against their **5 ALGO routing floor**: below it they stop sending inference requests to this node. **Alert above the floor** (e.g. `< 10`). Reads `0` before the first successful poll; cross-check the timestamp gauge below to tell "drained" from "never polled / stale". Present unless `signing_balance.poll_interval` is `0`. |
| `zs_signing_balance_last_success_timestamp_seconds` | Gauge | Unix time of the most recent successful signing-balance poll; `0` before the first. A timestamp that stops advancing means algod polling is failing and both balance gauges are stale — alert on staleness (e.g. `time() - … > 1800`) so a stuck poller isn't mistaken for a healthy balance. |
| `zs_provider_upstream_rejection_total{model,code}` | Counter | Non-2xx responses from the upstream LLM, by model and OpenAI `error.code` |
| `zs_reserve_capacity_slots{model}` | Gauge | Per-model concurrent-admission ceiling — `zs.models[<id>].max_active_tickets`, or the `zs.max_active_tickets` default when unset. The denominator for utilization. |
| `zs_reserve_inflight_slots{model}` | Gauge | Per-model slots currently held by admitted (reserved or in-flight) tickets, sampled at scrape time. `capacity − inflight` = free slots; **`0` free means the next reserve for that model `429`s** with `no_capacity`. Plot `inflight / capacity` for a utilization dashboard. |
| `zs_reserve_capacity_denied_total{model}` | Counter | Reserves rejected with `429 no_capacity` because the model was already at its `max_active_tickets` ceiling — the actionable "we're turning callers away" signal. **Alert on a sustained `rate() > 0`**: raise `max_active_tickets` (and the matching engine slots / VRAM) or add nodes. Distinct from `zs_ratelimit_denied_total` (per-IP/account throttle). |
| `zs_reserve_payer_slot_cap_denied_total{model}` | Counter | Reserves rejected with `429 payer_slot_cap` because a single authenticated payer already held its per-model `zs.payer_slot_cap` share. Distinct from `zs_reserve_capacity_denied_total` (the whole pool is full) — a non-zero rate here is *one* payer repeatedly reaching for more than its share (expected under abuse). If it's a legitimate high-parallelism payer being pinched, raise `zs.payer_slot_cap` (globally or per-model). |
| `zs_reserve_free_quota_total{outcome}` | Counter | Reserves for a **free** model refused by the per-payer daily free-ticket quota the escrow contract enforces. `exhausted` = `403` (the payer spent its 24h allowance; the message and `Retry-After` carry the reset) — a low background rate is normal on a popular free model, not a fault. `cold_miss_budget` / `chain_error` = `503` fail-closed, the allowance read was budget-denied or algod failed; **alert on a sustained rate of those two**, since they mean free reserves are being turned away for an infrastructure reason, not a policy one. Paid reserves never touch this counter. |
| `zs_reserve_grant_refused_total{outcome}` | Counter | Reserves paid from a [spending grant](#spending-grants) that were refused. An outcome starting with `grant_` is the code the caller got with a `403`: the grant, or the agent's key on it, won't pay for the ticket. Most are limits its owner set, and nothing on your node is wrong. `cold_miss_budget` / `chain_error` = `503 grant_unavailable`, the grant couldn't be read; **alert on a sustained rate of those two**. |
| `zs_hf_coordinates_total{result}` | Counter | HuggingFace Hub model-info lookups — both the startup tag warm and the advisory `?expand=coordinates` deep path — by outcome: `hit` (fetched coordinates and/or tags), `negative` (repo didn't resolve / 404), `error` (transient — timeout / 429 / 5xx / gated), `cached` (served warm). Zero when `discover_huggingface` is off. A `hit` rate confirms discovery is working; a sustained `error` rate means HF is unreachable, rate-limiting, or blocked. Advisory — never affects routing/pricing/settlement. |
| `zs_ratelimit_denied_total{bucket}` | Counter | Requests denied by the public-facing rate limiter, by bucket |
| `zs_builtin_tool_invocations_total{tool}` | Counter | Tool dispatches by tool name |
| `zs_builtin_tool_errors_total{tool}` | Counter | Tool errors by tool name |
| `zs_builtin_tool_duration_seconds{tool}` | Histogram | Tool latency |
| `zs_tool_loop_finished_total{outcome}` | Counter | Loop terminal states: `ok` (the model produced a final answer), `cap_exceeded` (hit the absolute iteration cap), `stalled` (repeated tool calls without progress), `provider_error` (the upstream LLM failed the round), `append_error` (a tool result couldn't be appended to the conversation), `leak_suppressed` (unparsed tool-call markup stood in for the answer on a budget-forced round — zero-cost, no answer shipped), `open_unconfirmed` (the payer's `open()` never confirmed and the watchdog cancelled), `policy_refusal` (a node-side policy gate refused the upstream response — today that's the xAI zero-data-retention check). Every one of these is pre-materialized at zero from boot, so `rate()` has a flat line to start from. |
| `zs_tool_call_leak_total{syntax,disposition}` | Counter | Rounds where the backend returned the model's native tool-call markup as visible content instead of parsing it into a tool call. Any sustained rate means the runtime has no tool-call parser configured for that model's chat template — on vLLM/SGLang, `--enable-auto-tool-choice` plus a `--tool-call-parser` matching the template. `disposition="recovered"` means the node ran the call anyway and the turn completed; `"suppressed"` means it happened on a round the input budget had already forced final, so the turn ended zero-cost with no answer. Run `zs-node doctor` to confirm. |
| `zs_tool_loop_iterations` | Histogram | Iterations per loop |
| `zs_tool_loop_duration_seconds` | Histogram | Wall time of a tool loop |
| `go_*`, `process_*` | Standard | Runtime + process metrics |

### Log lines worth alerting on

- `llama-server slot config` (informational; verify on every restart)
- `upstream LLM unreachable` (the backend stopped responding to health probes;
  the node is now advertising **zero models** and 503-ing reserves — see
  [LLM engine setup § Upstream health check](#upstream-health-check)) — paired
  with `upstream LLM reachable` once it recovers
- `oracle fetch failed; cache still serves last value until max_staleness`
  (the ALGO/USD oracle is unreachable — **non-fatal**: reserves still
  succeed, but `algo_usd_price` is pinned to `0` and the µALGO component of
  the per-request minimum charge is dropped for that cycle. See
  [Reserve still succeeds, but `algo_usd_price` is `0`](#reserve-still-succeeds-but-algo_usd_price-is-0-oracle-unavailable).)
- `settlement: confirmation failed, will retry` (settle txn submitted but
  algod didn't confirm within `ConfirmationTimeout`; entry flips back to
  `served` for retry)
- `settlement: terminal settle error; giving up` /
  `settlement: settle missed refund deadline; giving up` (terminal — that
  ticket needs manual reconciliation; for the latter the box is left for the
  contract's `refund_inactive` backstop)
- `signing-address ALGO balance is low` (the hot signing address's spendable
  balance dropped below `zs.signing_balance.warn_below_algos`, default 10 ALGO
  — refill before it reaches the 5 ALGO routing floor; paired with
  `signing-address ALGO balance recovered above the low-balance threshold`
  once topped up), `signing-address spendable ALGO is below the routing floor`
  (ERROR: under 5 ALGO spendable, proxies and clients have stopped sending
  inference requests here; paired with `… is back above the routing floor`),
  and `signing-address balance poll failed` (algod is unreachable, so the
  `zs_signing_balance_*` gauges are stale — see
  [Operator ALGO float](#operator-algo-float))
- `keystore: signing address not loaded` (refuses to start)

### What to dashboard

- `/livez` 200 rate (liveness — the process is alive). Don't alert on the
  `/healthz` 200 rate: it is *expected* to drop to 503 for the whole drain on
  every restart, so it pages on routine rollouts. Dashboard `/healthz` as the
  readiness/rotation signal instead.
- **Admission capacity / saturation.** Plot per-model utilization
  `zs_reserve_inflight_slots / zs_reserve_capacity_slots` (1.0 =
  full, the next reserve `429`s) and **alert on
  `rate(zs_reserve_capacity_denied_total[5m]) > 0`** — a non-zero
  denial rate is real callers being turned away because a model is pinned
  at its `max_active_tickets` ceiling. The gauges are the early warning
  (sustained high utilization); the denial counter is the page-worthy
  edge. Remedy: raise `max_active_tickets` (with the matching engine
  slots / VRAM — see [Capacity & memory](#capacity--memory)) or add nodes.
  Briefly hitting full is healthy use of capacity; *sustained* denials are
  the problem.
- Reserve 4xx / 5xx rate from the proxy (your node's contribution)
- Settlement state distribution from the SQLite ledger:
  ```sql
  SELECT status, COUNT(*) FROM settlements GROUP BY status;
  ```
  Steady state: most rows in `settled`; brief spikes in `settling` are
  normal. Persistent `served` accumulation means the settlement driver isn't
  draining (algod down, signing account underfunded, transient submit
  failures).
- `llama-server` VRAM (via `nvidia_smi_exporter` or similar)

## Day 2 — operations

### Top up the signing account

The signing account fee-pays every on-chain txn the node submits — every
`settle`, and (when enabled) the ACME DNS-01 and `ip_sync` updates. Budget an
active float, not just the operator-box MBR: roughly `5 ALGO + the account's
minimum balance + (daily_request_volume × 7,000 µALGO) + several days of
buffer` (see [Operator ALGO float](#operator-algo-float) for the per-request
fee breakdown). **Keep at least 5 ALGO spendable** (balance minus the Algorand
minimum balance): below that, proxies and clients stop sending inference
requests to the node. The `zs.signing_balance` poller watches it for you — it
publishes spendable ALGO as `zs_signing_balance_algos` on `/metrics`, WARNs below `warn_below_algos` (default `10` ALGO spendable),
and logs an ERROR under the 5 ALGO routing floor; the node also hard-refuses
to start below the `1` ALGO boot floor. A high-volume node should raise
`warn_below_algos` so the WARN still lands a poll ahead of the floor (sizing
in [Operator ALGO float](#operator-algo-float)). USDC settlement income lands
at the **owner** address, not the signing address, so refills need an
off-chain hop (swap USDC→ALGO and transfer, or a manual top-up). Alert on
`zs_signing_balance_algos` or the `signing-address ALGO balance is
low` log line and refill before it reaches the routing floor.

### Update pricing

1. Edit `zs.default_pricing` and/or the `pricing` sub-field of any
   `zs.models[<id>]` entry in `config.yaml`.
2. Restart the node. In-flight tickets carry their pinned rate; only new
   reserves see the new price.
3. Confirm via `/v1/zs/details` (and `/v1/zs/operators` on the proxy
   for the per-operator view).

### Update model context windows

1. Edit the `context` sub-field of the relevant `zs.models[<id>]`
   entry in `config.yaml`.
2. Restart the node. The proxy reads the updated capacity from
   `/v1/zs/details` on its next refresh.

### Update per-model concurrency caps

1. Add or edit `max_active_tickets` on the relevant `zs.models[<id>]`
   entry. Omit to inherit `zs.max_active_tickets`. Set explicitly to
   give the model its own independent pool size.
2. Restart the node. Each model's in-flight count is tracked
   independently; raising a per-model cap doesn't affect other models'
   pools.

`zs-node doctor` checks each cap against what the backend says it will admit, so
run it after the edit. On a backend that publishes its concurrency, `zs-node
init --from` also maintains these: it **lowers** a cap above what the backend
admits (and tells you it did), but never raises one you set below — capping low
is a throughput choice, and the wizard leaves your choices alone in the direction
that only costs throughput.

### Add or change a model

1. Add a `zs.models[<id>]` entry. If you're using
   `zs.default_pricing`, no `pricing` block is needed unless you want a
   per-model rate that differs from the default. Otherwise add a
   `pricing` block with explicit rates (use `input_rate: 0` /
   `output_rate: 0` to add it as a free model — see
   [Pricing § Free models](#free-models)).
2. Add a `context` sub-block (recommended; the node logs a warning if
   it's missing for a `local` model).
3. For `provider: "local"`, replace the entry under `llm.local.models`. A
   node hosts one local model by design; see
   [LLM engine setup § Serving multiple local models](#serving-multiple-local-models)
   if you need more than one.
4. For `provider: "openai_passthrough"` / `"vertexai"`, the upstream's model
   list governs availability; you're just declaring pricing/capacity here.
5. Restart.

### Rotate the signing key

1. Generate a new mnemonic + address in your wallet.
2. Add the new mnemonic to your keystore source (env var or cloud secret) —
   keep the old one too for now.
3. At <https://operator.zerosignal.ai/>, connect your **owner account** wallet,
   open your operator's page and use the node's "Update node" form, naming
   the new signing address. Signing keys are set per node; the current owner
   account is the only account that can rotate one.
4. Restart the node right after the update lands. It picks up the new
   on-chain `signing_addr`, matches it to the new mnemonic in the keystore,
   and starts signing with the new key. If you pinned `zs.signing_addr` in
   config, update it to the new address first, or the node refuses to start.
   The rotation takes effect on chain at once: from then
   on the contract accepts the node's `open()` and its side of `settle()`
   only under the new key, for tickets opened before the rotation too. Until
   the node restarts it can't open new tickets, and its settles are refused
   and retried. A settle still refused after about 15 minutes of retries is
   marked `failed`, and the node stops trying to collect it. It fails sooner
   once the ticket's settle deadline (`expires_at + settlement_grace_seconds`)
   passes, which is about 10 minutes after the ticket opened on the defaults.
5. Once you've verified the new key is active, remove the old mnemonic from
   the keystore. The node settles tickets opened under the old key with the
   new one, so it doesn't need the old key for them. A payer's `protest()`
   still checks the receipt against the key the ticket was opened under, so
   receipts the old key signed stay valid.

### Rotate the encryption key — nothing to do

There is no operator-managed encryption key to rotate. The node's ephemeral
sealing key rotates automatically in memory on a fixed cadence (and on every
restart), with a short decrypt-overlap so in-flight envelopes sealed to the
previous key still open. A sealing party that hits a just-rotated key refetches
`/v1/zs/details` and reseals to the current one. See
[Encryption keys](#encryption-keys-nothing-to-manage).

**Key rotation is automatic — there's only one encryption key and the node
manages it.** It generates a short-lived `age` sealing key in memory, signs it
with your on-chain signing key, advertises it, and regenerates it on a fixed
cadence (~20 min), keeping the previous one decryptable for a brief overlap
before erasing it. This needs **no operator action** — there is no file, no
on-chain transaction, and nothing is persisted (the key dies on restart by
design, which is what gives forward secrecy). There is **no durable anchor and
no fallback**: a sealing party that finds no fresh, signed, in-policy ephemeral
refuses the operator rather than downgrade, and a node whose rotation has
chronically failed 503s until it recovers. The only operator-visible effect is
the `ephemeral_*` fields on `/v1/zs/details` — `ephemeral_age_pubkey`,
`ephemeral_expiry`, `ephemeral_issued_at`, `ephemeral_deployment` and
`ephemeral_sig_v2` — that you can inspect to
confirm the node is advertising a fresh signed ephemeral.

**Deployment binding.** At startup the node logs `escrow deployment` with a
`deployment_id`: a hash of the network's genesis hash and the escrow app id.
Every ticket, receipt and ephemeral signature names that deployment, so a
signing key registered on testnet and mainnet cannot have one network's
tickets accepted on the other. A payer configured for a different network or
escrow, or one too old to name a deployment, gets `400 deployment_mismatch`
from the reserve; the fix is on the payer's side (its network or app id, or
an upgrade), not the node's. `/v1/zs/details` names the same id in
`deployment`, and payers skip a node naming an id other than their own: a
base URL registered on one network that reaches a node configured for another
gets no traffic from the first.

**Signed details and errors.** Payers read `/v1/zs/details` with a random
`?nonce=`, and the node signs the answer with its hot signing key, so a relay
between them cannot change your models, prices or limits. It signs its error
answers too, in an `X-Zs-Error-Sig` header, so a relay cannot refuse a request
in your node's name. This needs no configuration, but it has three
consequences:

- **Upgrade on time.** Payers on protocol 9.15 or newer drop a node that does
  not sign, relay-only nodes included. `proto_version` on `/v1/zs/details`
  shows what your node speaks.
- **Don't rewrite or cache the route.** A reverse proxy in front of the node
  must pass the query string and the response body through unchanged. A cached
  or edited answer fails the payer's check, and the node gets no traffic.
- **Don't replace error pages.** Turn off a proxy's or CDN's own error pages
  for the node (nginx's `proxy_intercept_errors`, a CDN's custom error pages),
  and pass `X-Zs-*` response headers through. A payer that reaches you through a
  relay cannot tell a replaced error from a forged one, so it no longer learns
  why the request was refused. Pass the node's `Access-Control-Expose-Headers`
  through too, and don't set your own: a browser can read only the headers it
  lists, and the web app needs every one the node lists.

Without a nonce, as in the `curl` examples here, you get the plain document.

### Rotate the owner account

Less common but supported. The owner address is where all USDC settlement
income lands, so treat this like moving a treasury account. Connect the
**current** owner account at <https://operator.zerosignal.ai/>, call
"Update Operator"
with the new owner address, and sign with the current owner key — only it can
authorize the change. Subsequent owner rotations, and any signing-key
rotation, must then come from the new owner account. The node signs with the
hot signing key, not the owner key, so a running node needs no restart for an
owner change — unless you've pinned `zs.owner_addr` in config, in which case
update it to match and restart.

### Upgrade the node

1. `git pull && go build` (or pull a new container image).
2. Restart the service — send SIGTERM (what systemd, Docker and Kubernetes all
   do) and the node drains rather than cutting callers off; see
   [Graceful shutdown](#graceful-shutdown) for the deadlines every layer has to
   honor for that to work. The settlement driver's `Recover()` runs at startup
   and reconciles any in-flight settles against algod, so a planned restart never
   loses ledger state.

> **Breaking change — `/healthz` and `/metrics` moved to a private port.**
> They now bind to `server.private_listen` (default `127.0.0.1:9091`)
> instead of the public `server.listen` port. Prometheus scrape targets,
> k8s liveness/readiness probes, and any uptime monitor pointed at
> `:9090/healthz` or `:9090/metrics` will start 404'ing after upgrade.
>
> Either re-point those at the new port (recommended — keeps `/metrics`
> off the public ingress) or set `server.private_listen: ""` in YAML
> (or `NODE_SERVER_PRIVATE_LISTEN=""`) to colocate ops routes back on
> the public listener exactly as before.
>
> Docker operators using the example compose / run snippets need to
> publish `127.0.0.1:9091:9091` and set `NODE_SERVER_PRIVATE_LISTEN=:9091`
> (see [Install — Option B](#option-b--docker)).

### Backups

- **Signing mnemonic** — same as any wallet seed; back up in your secret
  manager / paper / hardware safe. (There is no `node.key` to back up — the
  encryption key is an ephemeral in-memory key, disposable by design.)
- **`settlement.db`** — back up the WAL-mode SQLite file:

  ```bash
  sqlite3 /var/lib/zs-node/settlement.db ".backup /backups/settlement-$(date +%F).db"
  ```

  The contract's `refund_inactive` backstop protects funds, but the ledger
  is your only record of in-flight obligations. Daily backup is fine.

## Troubleshooting

> Start with [`zs-node doctor`](#diagnose-with-zs-node-doctor). It checks your
> config against your live backend and the chain in one pass, and catches the
> class of problem where your config advertises something the backend won't
> actually do — which produces client-visible failures your own logs never
> mention. `--trace=PATH` dumps every request and response for the cases it
> can't name for you.

### Callers see `502` / `504` from your CDN, ingress, or load balancer

Anything in front of the node can answer for it, and when it does, the reply
carries no protocol error code — so it is visibly *not* the node refusing the
request. Proxies and clients treat that as transient and retry (rotating to a
different relay, then re-sweeping the operator pool for up to a minute), so short
blips are absorbed. Persistent ones still cost you traffic, because a peer that
keeps failing against you demotes you in its routing for minutes at a time.

Two causes worth checking, in order:

- **Restart gaps.** If your front door serves 5xx while the node is down, use the
  drain (see `server.drain_*` in the configuration reference) and point your
  readiness probe at the private listener. A drained node stops advertising and
  peers route away *before* the gap opens, so no caller ever meets the 5xx.
- **Origin timeouts shorter than the silence your callers actually produce.** A
  gateway that gives up during that silence reports `504` (or Cloudflare `524`)
  even though the node was working. How much silence you have to survive depends
  entirely on how the caller asked, and the two answers are far apart:
  - **Streamed requests** — the node writes its response headers at admission and
    then emits a `: zs-keepalive` SSE comment through the silence
    (`server.sse_keepalive_interval`), which keeps most intermediaries happy. Your
    origin **read/idle** timeout still has to exceed your worst-case
    time-to-first-token, since the keepalive only starts once the response has begun.
  - **Buffered (non-streaming) requests** — there is no keepalive and there cannot
    be one: the response is a sealed all-or-nothing body, so nothing crosses the
    connection until the model has finished the entire reply. Your origin timeout
    has to exceed your slowest **complete generation**. This is the usual cause of
    a `504` landing almost exactly on a round minute, and it applies to
    `/v1/images/*` and to any relayed forward as well.

  You can't control which shape callers use, so size for the buffered case.
  Common defaults that are too low: nginx `proxy_read_timeout` (60s), AWS ALB idle
  timeout (60s), Cloudflare (~100s, **not raisable** except on Enterprise — a hard
  ceiling to design around, not tune).

  Timeouts are judged more slowly than other errors — no single one is blamed on
  you, since a caller can't tell your gateway giving up from a slow model — but
  repeated forward timeouts through you, while your peers carry the same nodes
  without them, do eventually demote you in routing. It fades on its own once it
  stops.

Note the 52x range (521 origin down, 522 connect timeout, 523 origin unreachable,
524 origin timeout) is Cloudflare-specific and always means the problem is
between Cloudflare and your node, not in the protocol.

### Node won't start: "missing signing address in keystore"

The address in `zs.signing_addr` (or the on-chain operator box,
if no override) doesn't match any mnemonic loaded from env or
`ZS_MNEMONIC_URLS`. Check:

- The mnemonic env var is set in the service's environment (not just your
  shell). For systemd, verify `EnvironmentFile=` points at a readable file.
- The mnemonic encodes the right address. Decode it locally:
  `algokit goal account from-mnemonic` (or any wallet that surfaces the
  derived address).
- The on-chain operator record has the address you think it does — open
  <https://operator.zerosignal.ai/> and check.

### Reserve fails with "transaction not found in mempool" / `payment_verification_failed`

The algod the node is pointed at isn't observing pending transactions, so
`algod.PendingTransactionInformation(txid)` returns 404 during the window
between the payer submitting and the network confirming. Fix it by giving
the node an algod that subscribes to the txn broadcast — see
[Algorand wiring § Algod must observe the mempool](#algod-must-observe-the-mempool).
If it's a self-hosted non-relay non-participation node, set
`ForceFetchTransactions: true` in the algod's `config.json` and restart it.

If you tighten `zs.mempool_poll_timeout` / `mempool_poll_interval` you
can mask this transiently on a slow algod, but those knobs are for poll
spacing, not visibility — without mempool observation no amount of polling
will help.

### Reserve still succeeds, but `algo_usd_price` is `0` (oracle unavailable)

The cached ALGO/USD quote is older than `oracle.max_staleness` (or the
refresher has never completed a first fetch). This is **non-fatal** —
the node still issues tickets — but for that reservation cycle it pins
`algo_usd_price = 0` in the reserve response and drops the µALGO
component of the per-request minimum charge to `0` (the token component,
`zs.min_charge.output_tokens`, is config-only and unaffected; see
[Per-request minimum charge](#per-request-minimum-charge-zsmin_charge)).
In-flight tickets are unaffected — rates and `min_price` were pinned at
reserve. `/v1/zs/details` reports `oracle_healthy: false` and, while
the cache has ever been warmed, the last-known quote under
`algo_usd_price` / `algo_usd_at` (with `min_charge_microusdc` omitted).

Causes:

- CoinGecko is rate-limiting or down. Check via `curl
  https://api.coingecko.com/api/v3/simple/price?ids=algorand&vs_currencies=usd`.
- Egress is blocked.
- Clock skew on the node host (oracle compares timestamps).

Workarounds: increase `oracle.max_staleness` cautiously, or point
`oracle.endpoint` at a self-hosted mirror. If you don't run the µALGO
minimum-charge component (`zs.min_charge.algo_txns: 0`, the default)
and your clients don't surface ALGO network fees in USD, an unhealthy
oracle is harmless.

### Reserve returns 429 `no_capacity`

The model's `max_active_tickets` pool is saturated — every slot is held by
an in-flight (or just-reserved) request, so admission is refused with a
short `Retry-After`. Confirm and quantify it on `/metrics`:
`zs_reserve_inflight_slots{model} == zs_reserve_capacity_slots{model}`
for the affected model while `zs_reserve_capacity_denied_total{model}`
climbs. Then either:

- Raise `max_active_tickets` (and verify VRAM headroom for the new
  `parallel_slots`).
- Lower `ticket_ttl` so unused reserves recycle faster.
- Add another node serving the model so the proxy can spread load.

(This is distinct from the rate limiter's `429 rate_limited`, which is
per-IP/account — see [Rate limiting](#rate-limiting-public-facing-nodes).)

### Reserve returns 429 `payer_slot_cap`

A *single* payer is holding its `zs.payer_slot_cap` share of the model's
pool and asked for another concurrent slot — so admission is refused with a
short `Retry-After`, distinct from `no_capacity` (which means the *whole*
`max_active_tickets` pool is full, across all payers). Confirm on `/metrics`:
`zs_reserve_payer_slot_cap_denied_total{model}` climbs while
`zs_reserve_inflight_slots{model}` is still **below** the model's capacity.
Then:

- If it's abuse — one account trying to monopolize the model — this is the
  cap doing its job; no action needed.
- If it's a legitimate high-parallelism caller, raise `zs.payer_slot_cap`
  (globally) or `zs.models[<id>].payer_slot_cap` (that model only), or set
  it to `0` to disable the per-payer cap and rely on `max_active_tickets`
  plus the `reserve_per_account` rate limit alone.

The cap only resists a determined attacker when `require_payer_sig` is on
(default) — otherwise `payer_addr` is spoofable and the attacker rotates it.

### Reserve returns 403 `free_quota_exhausted`

Only reachable on a **free** model. The payer has used its daily
allowance of free tickets (20 per fixed 24-hour window, starting
at their first free ticket) and is refused until the window resets; the
error message and `Retry-After` both carry the wait. Nothing on your
node is wrong and there is no knob to raise — the cap is enforced by
the escrow contract and applies network-wide, so the same payer would
be refused by any node. (That's also why it's a `403` and not a `429`:
a `429` would invite clients to back off and retry, or fail over to
another operator, and neither helps.) Confirm on `/metrics` via
`zs_reserve_free_quota_total{outcome="exhausted"}`.

What to check instead: if the *same* counter's `cold_miss_budget` /
`chain_error` labels are climbing, the refusals are `503`s, not `429`s —
that's the allowance read failing (algod unreachable, or a
rotating-address flood exhausting the cold-miss budget), and it turns
away legitimate free reserves. Treat that like an algod-connectivity
alert.

### Reserve returns 403 `grant_…`

The caller pays from a [spending grant](#spending-grants), and the grant or
the caller's key on it won't pay for this ticket. The code says why: the grant
or key is revoked, expired or unknown, a limit is reached, or the balance is
too low. The message tells the caller, and there is nothing to change on your
node: a daily limit starts over after 24 hours, the limit on open tickets frees
up as tickets end, and the grant's owner can change the rest. Three codes are
about your node:

- `grant_operator_not_approved`: the owner's list of operators doesn't include
  yours. Ask the owner to add your operator id if you expected this work.
- `grant_ticket_too_long`: the model's `expires_after` plus the settlement
  grace is over 24 hours, less 30 seconds for the chain's clock. Lower
  `expires_after`.
- `grant_free_ticket`: the model is free, and on Algorand a grant pays only for
  tickets with a price.

A `503 grant_unavailable` is different: your node couldn't read the grant.
`zs_reserve_grant_refused_total` says why. On `chain_error`, check your algod or
Solana RPC, as for any other failed chain read; the log line has the cause. On
`cold_miss_budget` the RPC is fine, and more new agents or grants arrived at
once than your node reads at a time.

### `llama-server` crash loops

The supervisor restarts up to 5 times in 60s, then gives up. Check:

- The GGUF path is correct and readable by the node user.
- `gpu_layers` doesn't exceed VRAM (drop to a smaller value or smaller
  quant).
- `context_window × parallel_slots` fits VRAM (see capacity rule of thumb).
- `extra_args` doesn't include `-c`, `--ctx-size`, `--parallel`, `-np`, or
  `--cont-batching` — those are derived from config and rejected at
  validation. If they slip through, llama-server takes the **last**
  occurrence, silently breaking the per-session contract.
- For dual-GPU, NVLink missing (`row` mode is slow without NVLink). Try
  `--split-mode layer`.

### Settlement entries stuck in `settling`

The settle txn submitted but algod hasn't confirmed it within
`ConfirmationTimeout` (30s). The driver flips them back to `served` after
timeout and retries. Persistent stuck-in-settling means:

- algod is unreachable.
- Signing account out of ALGO (no fee budget). Top up.
- Network congestion — confirmations are slow but eventual.

The 30s confirmation timeout retains `SettleTxID`, so a confirmation that
arrives late is reconciled by `Driver.Recover()` on the next restart.

### Out of VRAM at startup

Lower one of:
- `llm.local.models[].context_window`
- `llm.local.parallel_slots` (set explicitly to override the auto-derive)
- `zs.max_active_tickets` (also lowers auto-derived `parallel_slots`)
- `gpu_layers` (some layers run on CPU; slower but fits)

Or use a smaller quant (Q4_K_M → Q3_K_S) or a smaller base model.

### Container can't reach algod / CoinGecko / upstream LLM

Check egress firewalls. The node needs HTTPS to:

- algod endpoint (or your override)
- `api.coingecko.com` (unless `oracle.endpoint` overridden)
- Your upstream LLM URL (passthrough or Vertex AI)
- `api.github.com` and `tmaproduction.blob.core.windows.net` (GitHub's storage), for a
  TEE node's [release record](./tee.md#the-stated-costs-of-rung-1)

`curl -v` from inside the container is the fastest diagnostic.

### Listener binds

`server.listen` defaults to loopback (`127.0.0.1:9090`); a serving node binds all
interfaces (`:9090`, dual-stack) — the node faces clients directly, so serve
HTTPS with `tls.mode: acme`, or terminate TLS at a single reverse proxy in front
of it (never a load balancer across instances). The
private listener, `server.private_listen` (default `127.0.0.1:9091`, serving
`/healthz`, `/livez` and `/metrics`), stays loopback — override to `:9091` (all interfaces)
only if probes / scrape live in another container, or set it to empty to colocate
ops routes on the public port. In YAML / compose, quote the value as `":9091"`
because the leading colon is otherwise a mapping marker.

## Reference

- [`../DEVELOPMENT.md`](../DEVELOPMENT.md) — node architecture and HTTP surface
- [`../config.example.yaml`](../config.example.yaml) — complete annotated
  config template
- [`../internal/llm/LOCAL_PROVIDER.md`](../internal/llm/LOCAL_PROVIDER.md) —
  llama.cpp supervisor concurrency and slice rollout status
- [keystore README](https://github.com/TxnLab/zerosignal/blob/main/go/keystore/README.md) —
  mnemonic loading, supported cloud secret schemes
- [`SPEC.md`](https://github.com/TxnLab/zerosignal/blob/main/SPEC.md) — wire protocol, envelope
  format, admission/settlement details
- <https://operator.zerosignal.ai/> — the hosted operator dashboard for
  `createOperator` / `updateOperator` / directory browsing
- <https://docs.zerosignal.ai/for-operators/what-is-an-operator> — the published
  operator guide

### HTTP endpoints

The node binds two listeners. Public protocol traffic terminates on `server.listen` (default loopback `127.0.0.1:9090`; bind `:9090` to serve). Operator-only routes terminate on `server.private_listen` (default `127.0.0.1:9091`, loopback) so they stay off the public port. Setting `private_listen` to the empty string colocates everything on the public port (back-compat for single-port setups).

| Path | Method | Listener | Audience | Notes |
|---|---|---|---|---|
| `/healthz` | GET | private | Monitoring | **Readiness** probe. `503 {"status":"draining"}` for the whole drain — that's what pulls the node out of rotation |
| `/livez` | GET | private | Monitoring | **Liveness** probe. `200` whenever the process is responsive, including while draining |
| `/metrics` | GET | private | Operator | Prometheus exposition |
| `/v1/zs/details` | GET | public | Proxy / clients | Operator self-description |
| `/v1/zs/reserve` | POST | public | Proxy / clients | Phase-1 admission. Body is age-sealed (`Content-Type: application/vnd.zs-reserve+json`, confidentiality-only — hides `payer_addr` from relays); plaintext is rejected `415`. Never sees prompts. |
| `/v1/zs/attestation` | GET | public | Proxy / clients | TEE evidence bundle (404 when TEE disabled) |
| `/v1/zs/settle-ack` | POST | public | Proxy / clients | The payer's signed half of the atomic settle group, for the node to submit (proto 9.12+). Body is age-sealed (`application/vnd.zs-settle-ack+json`). Rate-limited by the `llm_per_ip` bucket. Registered only when the settlement ledger and algod are configured. |
| `/v1/chat/completions` | POST | public | Proxy / clients | Sealed envelope only; streamable |
| `/v1/responses` | POST | public | Proxy / clients | Sealed envelope only; streamable |
| `/v1/models` | GET | public | Proxy / clients | Model list (always plaintext). Entries carry **whatever you have declared** — token rates, context window, max output, modalities, capability flags — in the OpenAI-compatible shape, drawn from the same catalog as `/v1/zs/details`. Anything you haven't declared is omitted. The long-context tier and the per-image / per-tool-call rates appear on `/v1/zs/details` only, and a model those dominate (an image-route model, or a free-token model with priced tools) publishes no price here at all. |
| `/v1/models/{id}` | GET | public | Proxy / clients | Single-model lookup; identical entry to the one in the list. |

### Environment variables

| Variable | Source | Notes |
|---|---|---|
| `NODE_CONFIG` | YAML config path | Overrides `--config` flag default |
| `NODE_SERVER_LISTEN` | YAML override | Public bind address (protocol routes) |
| `NODE_SERVER_PRIVATE_LISTEN` | YAML override | Private bind address (`/healthz`, `/livez`, `/metrics`); empty colocates on public |
| `NODE_ALGOD_NETWORK` / `_ENDPOINT` / `_TOKEN` | YAML override | Algod connection |
| `NODE_ZS_*` | YAML override | Any field under `zs.*` (see `internal/config/config.go::applyEnv`) |
| `NODE_LLM_PROVIDER` | YAML override | Provider selector |
| `NODE_LLM_OPENAI_API_KEY` | **Env-only** | Never put in YAML |
| `NODE_LLM_OPENAI_BASE_URL` / `_TIMEOUT` / `_TRANSLATE_RESPONSES_TO_CHAT` | YAML override | OpenAI passthrough |
| `NODE_LLM_OPENAI_MAX_RETRIES` / `_RETRY_BASE_DELAY` / `_RETRY_MAX_DELAY` / `_RETRY_TOTAL_CAP` | YAML override | Transient-upstream-error retry budget (429/502/503/504) |
| `NODE_LLM_OPENAI_DEBUG_DUMP_ERRORS` | YAML override | **Dev-only**: dump upstream request + error response to stderr on non-2xx; rejected under `tee.mode != none` |
| `NODE_LLM_HEALTH_CHECK_INTERVAL` / `_TIMEOUT` / `_FAILURE_THRESHOLD` | YAML override | Upstream health probe (see [LLM engine setup § Upstream health check](#upstream-health-check)) |
| `NODE_LLM_LOCAL_*` | YAML override | Local llama.cpp supervisor |
| `NODE_LLM_VERTEXAI_PROJECT` / `_LOCATION` / `_TIMEOUT` / `_ENDPOINT` | YAML override | Vertex AI |
| `<NAME>_MNEMONIC` | **Env-only** | Any var ending `_MNEMONIC` is a signing mnemonic |
| `ZS_MNEMONIC_URLS` | **Env-only** | Comma-separated `name=scheme://path` cloud-secret URLs, or `name=literal:<key>` entries |
