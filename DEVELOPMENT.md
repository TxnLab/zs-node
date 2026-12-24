# Developing `zs-node`

Server-side daemon that terminates ZeroSignal's encrypted envelopes, forwards the decrypted prompt to an upstream OpenAI-compatible LLM, seals the response back, and drives the operator side of on-chain settlement. Installing and running a node is in [`README.md`](./README.md) and the [operator guide](https://docs.zerosignal.ai/operators); this file is the developer reference.

System overview, service map, and protocol spec: [`README.md`](https://github.com/TxnLab/zerosignal/blob/main/README.md) and [`SPEC.md`](https://github.com/TxnLab/zerosignal/blob/main/SPEC.md) in `TxnLab/zerosignal`.

## HTTP surface

The node binds two listeners. Public traffic terminates on `server.listen` (default `127.0.0.1:9090`); operator-only routes (`/healthz`, `/livez`, `/metrics`) terminate on `server.private_listen` (default `127.0.0.1:9091`). Setting `private_listen` to the empty string colocates everything on the public port (back-compat for single-port deployments).

**Public** (`server.listen`):

| Method | Path | Notes |
|---|---|---|
| `POST` | `/v1/chat/completions` | Sealed envelope only; streamable. |
| `POST` | `/v1/responses` | Sealed envelope only; streamable. |
| `POST` | `/v1/images/generations` | Sealed envelope only; image generation. |
| `POST` | `/v1/images/edits` | Sealed envelope only; image edit (multipart upload). |
| `GET` | `/v1/models` | Model list (always plaintext). |
| `GET` | `/v1/models/{id}` | Single-model lookup. |
| `POST` | `/v1/zs/reserve` | Two-phase admission, Phase 1: returns a signed `Ticket` + wrapped `K_response`. Request is sealed (`application/vnd.zs-reserve+json`, confidentiality-only seal to the target so a relay can't read `payer_addr`); sealed-only (415 on plaintext). The *response* stays plaintext (`wrapped_response_key` is itself age-wrapped). |
| `POST` | `/v1/zs/settle-ack` | The payer's completed atomic settle group, sealed (`application/vnd.zs-settle-ack+json`), for the node to submit (SPEC.md §3a "Settle ack"). Registered only with a settlement ledger and algod. |
| `GET` | `/v1/zs/details` | Operator self-description (model list, capacities, NFD). With `?nonce=<64 hex>`, the same document signed by the node's ticket-signing key (SPEC.md §3c "Signed details"). |
| `GET` | `/v1/zs/attestation` | TEE evidence bundle (404 when TEE disabled). |
| `POST` | `/v1/zs/relay` | Transport-privacy relay forwarding (SPEC.md §3f). Registered only when a relay directory is available (escrow + algod configured, or the Solana rail); the `escrow_app_id==0` isolation mode leaves it off. |

**Private** (`server.private_listen`):

| Method | Path | Notes |
|---|---|---|
| `GET` | `/healthz` | Readiness probe. `503 {"status":"draining"}` for the whole graceful drain. |
| `GET` | `/livez` | Liveness probe. `200` whenever the process is responsive, including while draining. |
| `GET` | `/metrics` | Prometheus exposition. |

`unwrapRequest` requires `Content-Type: application/vnd.zs+json`; non-envelope POSTs to the prompt-carrying endpoints are rejected unconditionally with 400 `bad_envelope`. The decrypted body is peeked for `"stream": true` to pick the buffered or streaming provider method. Every response is sealed: `application/vnd.zs+json` body + `X-Zs-Response-Key` header (non-streaming) or `event: zs\ndata: <b64>\n\n` frames (streaming).

`[DONE]` is **always plaintext**, even on encrypted streams (SPEC.md §5.3).

## Architecture

Three layers in `internal/`:

| Package | Role |
|---|---|
| `config` | YAML + env loading. `validate()` resolves the algod connection and surfaces the network/escrow wiring on the `Config`. (The node holds no long-lived age identity — request encryption uses an in-memory ephemeral key, see `server`.) |
| `llm` | Provider seam. `Provider` is `[]byte`-in / `[]byte`-out (no Go-struct round-trip on the hot path). Implementations: `OpenAIPassthrough` (any OpenAI-compatible HTTP upstream; `LMStudioProvider` / `LlamaCppProvider` are thin subclasses with runtime metadata), `LocalLlamaProvider` (supervised `llama-server` child — see [`internal/llm/LOCAL_PROVIDER.md`](./internal/llm/LOCAL_PROVIDER.md)), and `VertexAIProvider` (Google Vertex AI's OpenAI-compatible surface, ADC-authenticated). All set their own `Authorization` and never forward client auth. `WrapWithResponsesTranslation` emulates `/v1/responses` on top of any chat-only backend — applied unconditionally to `LocalLlamaProvider` and `VertexAIProvider`, which serve chat only. Every transport pumps SSE through the one framer, `pumpSSEFrames` (`internal/llm/sse.go`), which reads with `bufio.ReadBytes('\n')` (Scanner's 64KB line cap breaks on large tool-call frames). `HealthMonitor` re-probes `Provider.DiscoveredModels` on `llm.health_check.interval` and is the single owner of the discovered-model snapshot the server reads (provider impls no longer cache it). |
| `server` | HTTP routes + envelope glue. `wire.DecryptRequest` unseals; `wire.ResponseSealer` seals (per-request, AAD-binding both `algorand_tx_id` and `ticket_id` plus a frame index for streams). The ticket store (`tickets.go`) is the admission substrate. |
| `settlement` | Settlement ledger + driver (see below). |
| `probe` | Backend interrogation for `zs-node init`: fingerprints the runtime, resolves the real API root, maps which endpoints exist, and probes each model for tool use / reasoning / vision / image caps / cached-token reporting. Enriches from the models.dev catalog and HuggingFace, then records per-field **origins** — a live probe of *this deployment* outranks any catalog claim about the model. Model discovery goes through the same `llm` providers the daemon uses, so the wizard cannot disagree with the node it configures. |
| `preflight` | The boot-time "can this node run?" reads, shared by the daemon, the admin subcommands, and `init`: the on-chain operator/node box load plus the owner-USDC-opt-in and signing-balance checks. `ReadIdentity` is the reporting form (a missing box is a nil field, not an error); `LoadOperatorFromChain` is the fail-fast form `main.go` uses. |
| `balance` | Background poller that reads the hot signing address's ALGO balance on `zs.signing_balance.poll_interval` (default 5m) and publishes the spendable part (balance − min-balance) as the scrape-time `zs_signing_balance_algos` gauge (+ a last-success timestamp), with a de-duped WARN log when spendable drops below `warn_below_algos` and a de-duped ERROR below `selection.MinSignerSpendableMicroAlgos` — the 5 ALGO spendable floor under which proxies and clients stop sending inference requests to the node (it stays a valid relay hop). The signing address fee-pays every txn the node submits, so this is the early warning before settlement / ACME / ip_sync start failing at admission. Lifecycle (`WarmUp`/`Start`/`Stop`) mirrors `llm.HealthMonitor`; runs for relay-only nodes too. On the Solana rail it reads lamports above the 890,880-lamport reserve payers subtract, publishes `zs_signing_balance_sol`, WARNs below `warn_below_sol` (default 0.05) and logs the ERROR below `selection.MinSignerSpendableLamports`, one open's fees. |

### Request flow

1. **Decrypt** with `DecryptRequest`. `s.tickets.Peek` recovers `K_response` non-destructively, `verifyAdmissionTag` checks the proof-of-possession HMAC over the un-mutated body, then `s.tickets.Consume` flips the ticket consumed.
2. **Verify payment** (`verifyPaymentGroup`): treat the envelope's `algorand_tx_id` as the `escrow.open` app-call txid. If the inner frame carries `open_group` (proto 9.12+), check that its gtxn[1] has that txid, run `escrow.VerifyOpenAppCall` (`github.com/TxnLab/zerosignal/go/escrow`) on it, then submit the group (`submitOpenGroup`). Otherwise fetch the app call via `algod.PendingTransactionInformation` and run the same check. Populates `rc.payerAddr` from the app call's `payerAddr` ABI arg, or from the signed reserve when a spending grant pays, since `openFromGrant` has no such arg. The payment sibling is **not** re-checked — algod admitting `open()` to the mempool means TEAL approved the whole group. `escrow_app_id == 0` skips this step entirely, but only as a test-isolation hook (the proxy refuses `escrow_app_id == 0` outright and discovery is on-chain, so a real node always runs with a real app id).
3. **Mutate body** (after the payment-tied AAD is verified): `inject.InjectSafetyIdentifier` (`zs:` + base64(HMAC-SHA256(operator-scoped key, payer)), gated by `zs.inject_safety_identifier` — **default off**, opt-in) and `inject.InjectStreamOptionsIncludeUsage` for streamable chat-completions. Ambient context like the current date is the chat client's responsibility — the node deliberately does not auto-inject it, since that's a chat-product concern (and a top-of-prompt timestamp would bust upstream prefix caches on every turn).
4. **Forward** to the upstream LLM via `Provider.Stream` or `Provider.NonStream`.
5. **Seal** the response. For streams, the node unconditionally forces `stream_options.include_usage=true` (there is no operator knob — the startup usage probe refuses to boot against a backend that can't report usage, and a completed stream that reports none bills the estimated fallback rather than zero); the injected usage-only chunk is detected via `extractUsageChunk`, logged, and stripped from the client-visible stream so the SSE shape matches what OpenAI would have sent.
6. **Receipt + settlement**: `signReceipt` produces a `UsageReceipt`; the receipt is delivered out-of-band (`X-Zs-Receipt` header on non-stream, `event: zs-receipt` on stream). `markServed` adds the entry to the settlement ledger and nudges the driver.

Provider errors must be **sealed** so the proxy can surface them. Pre-envelope errors (malformed envelope, bad fields, ticket failures) use plaintext `writeOpenAIError` — there is no key to seal with at that point, so the proxy treats them as transport errors per SPEC.md §10. The middleware signs them instead (`signErrors`, `error_sig.go`; SPEC.md §10 "Signed errors"), so a payer behind a relay can tell the node's refusal from one the relay wrote. The exception is the per-IP limit's `429` (`perIP`), which goes out unsigned, since through a relay that IP is the relay's.

A reserve may name a **spending grant** (`grant_id`, SPEC.md §3a "Spending grants"): money its owner put in the escrow for keys the owner lists. The payer is then one of those keys, which needs no account, and the node opens the ticket from the grant and settles it back there. `grantGate` (`grant_gate.go`) reads the grant before a slot is held and refuses with the reason it won't pay (`403 grant_…`), in place of the checks of the payer's own money.

### Settlement driver

State machine: `served → settling → settled`. Transient submit failures flip back to `served` and retry up to a hardcoded 30-attempt budget (`MaxAttempts` in `main.go`'s `settlement.DriverConfig` literal); persistent failures are terminal and logged. The lapse path has its own separate budget — `MaxLapseAttempts`, which `main.go` leaves unset, so `settleLapsed` retries run at `NewDriver`'s default of 5. None of these are YAML-configurable. The `settling → settled` transition is gated on a real on-chain confirmation: after `escrow.ComposeSettle` returns a txid, the driver polls `algod.PendingTransactionInformation(txid)` every 500ms (`ConfirmationPollInterval`, also hardcoded in `main.go`) until `ConfirmedRound > 0` or `ConfirmationTimeout` (30s) elapses. Timeout flips back to `served`; `SettleTxID` is retained so the recovery path can reconcile against a txn that confirmed late.

**Recovery at startup.** `main.go` calls `Driver.Recover(ctx)` before `Start`. It scans the two "submitted, outcome unknown" statuses and polls each entry once:

- `settling` — confirmed and the ticket box is gone → `settled`; confirmed but the box survives (the operator co-signed first) → `pending_lapse`; unconfirmed → back to `served` for resubmission.
- `lapse_settling` — confirmed → `settled` outright (no box check; `settleLapsed` finalizes); unconfirmed → back to `pending_lapse`.

`served` and `pending_lapse` need no recovery: the driver re-derives its work-list from the store on every tick (`ClaimNextDue` / `ClaimNextLapseDue`), so a crashed-mid-flight entry is simply re-picked. The contract rejects duplicate settles, bounded by the attempt budget.

**Store durability.** `zs.settlement_db_path` picks the backend:
- `<path>` — pure-Go `modernc.org/sqlite` with WAL journaling, 5s busy_timeout. **Recommended for production.**
- `:memory:` — ephemeral SQLite (real code path, no file).
- `""` — in-memory `MemoryStore` (non-durable; a crash loses the in-flight ledger, though the contract's `refund_inactive` backstop still protects payer funds). Local dev only.

Every `Store` impl runs the same harness in `store_contract_test.go`, so adding a Postgres backend is a one-liner in tests.

The proxy's payer-side `AckSettle` runs independently; either side of the co-signed settle can land first and the contract finalizes once the second matching call arrives.

### Pricing

`zs.models[<id>].pricing` is per-model USD-per-1M rates (the unit most AI providers quote pricing in). Reserve converts to microUSDC-per-1M directly (USDC has 6 decimals and is dollar-pegged, so `ceil(usd_per_1m * 1_000_000)`); these are pinned into the signed ticket and become the contract's USDC escrow amount. The CoinGecko ALGO/USD oracle (`internal/oracle/`, cached, 5-min staleness limit) is still read at reserve time and returned as `algo_usd_price` so the proxy / TUI can convert *ALGO network fees* (open + ack-settle group fees, paid in real ALGO) to USD; it is not in the ticket-pricing path. `zs.models[<id>].context` is a defense-in-depth ceiling — the proxy is the primary sizing gatekeeper, but a misconfigured proxy can't force an oversize request through here. Concurrent admission is capped per-model: `zs.max_active_tickets` is the default per-model pool size, and `zs.models[<id>].max_active_tickets` overrides it for one specific model.

## Configuration

`config.yaml` by default; override with `--config` or `NODE_CONFIG`. Env vars override YAML (`NODE_*` prefix; see `internal/config/config.go::applyEnv`). API keys come from env (`NODE_LLM_OPENAI_API_KEY`); never commit them.

`zs-node init` generates one, for either rail (`--network=solana-localnet|solana-devnet` writes a Solana node's `chain` block). It points at an LLM backend, works out what it is and what it can actually do, and writes a commented `config.yaml` — round-tripping the result through `config.Load` first, so it never emits a file the daemon would reject. See [`docs/operator-guide.md#quick-start-zs-node-init`](./docs/operator-guide.md#quick-start-zs-node-init); the interrogation engine is `internal/probe`, the wizard and its YAML template are `internal/cli/init*.go`. To run a node against a local chain, with a payer and the operator dashboard beside it, follow [`LOCALNET.md`](https://github.com/TxnLab/zerosignal/blob/main/LOCALNET.md) in `TxnLab/zerosignal`.

`zs-node doctor` runs the same interrogation against a config that already exists, and reports where what the config *declares* disagrees with what the backend *does* — the failure mode nothing else surfaces, since the node faithfully advertises whatever it was told. It adds the config and chain preflights around that, and `--trace=PATH` dumps every probe exchange as JSONL (full bodies, credentials redacted) for the cases a verdict can't explain. See [`docs/operator-guide.md#diagnose-with-zs-node-doctor`](./docs/operator-guide.md#diagnose-with-zs-node-doctor); the command is `internal/cli/doctor*.go`, the tracer and the Responses A/B are `internal/probe/{trace,responses_paths}.go`.

### LLM provider selection

`llm.provider` picks the upstream:

- `openai_passthrough` — forwards to any OpenAI-compatible base URL (real OpenAI, Anthropic's OpenAI-compatible endpoint, vLLM, LMStudio, etc.). Configure `llm.openai.base_url` + `llm.openai.api_key`. Set `llm.openai.translate_responses_to_chat: true` only for upstreams without a `/v1/responses` surface — the translator drops `previous_response_id` and `reasoning` and emits an empty `response.id`, so leave it false whenever the upstream implements `/v1/responses` natively.
- `lmstudio` — a locally-running LM Studio. Same chat path as `openai_passthrough` plus runtime metadata (context length, vision, reasoning, tool use) via `/api/v1/models`. `translate_responses_to_chat` defaults to **false** — recent LM Studio implements `/v1/responses` natively. Pin it to `true` only for older LM Studio builds.
- `llamacpp` — an externally-running `llama-server`. Same chat path as `openai_passthrough` plus runtime metadata via `/props`. `translate_responses_to_chat` defaults to **true** because `llama-server` has no `/v1/responses` surface.
- `kronk` — an externally-running [Kronk](https://github.com/ardanlabs/kronk) server: llama.cpp linked in-process via yzma behind its own Go serving layer, with a **real multi-model pool** (memory-budget admission, eviction, idle TTL) that `llama-server` has no equivalent for. Same chat path as `openai_passthrough` plus runtime metadata via `/v1/kronk/models` + `/v1/kronk/catalog`, and a per-model `/v1/kronk/models/{id}` for the resolved context window (re-read every probe, never cached — Kronk recomputes that number from current hardware state rather than reporting a property of the GGUF, so a cached copy would over-advertise capacity the backend no longer serves). Those paths hang off `llm.openai.base_url`, not the host root, so a Kronk behind a path-prefixing reverse proxy works as long as `base_url` carries the prefix. `translate_responses_to_chat` defaults to **false**; Kronk serves `/v1/responses` first-class, and `ResponseStream` is overridden to force `stream_options.include_usage` because Kronk 1.30.3 made streaming usage opt-in on that endpoint too (without it the terminal event carries no usage and the request bills the estimate). The provider is **required, not an enrichment**: Kronk's `/v1/models` ids never name the repo the model came from, in either of the two shapes it has served — bare GGUF file stems up to v1.31.3, canonical `<org>/<file stem>` from v1.31.4 — so under a plain passthrough the provenance gate either drops every model from the advertised catalog (a stem is unguessable) or admits them all on a derived ref for a repo that does not exist (the canonical form *looks* like an HF `org/repo` pair; the repo is actually the file's parent directory, typically `…-GGUF`). This provider reconstructs `hf:<org>/<repo>@<rev>` from Kronk's models-directory layout and reports it as `DiscoveredModel.Source`. The catalog lookup accepts both id shapes from one path (`kronkCatalogKeys`), since operators upgrade Kronk independently of the node; `zs-node doctor` fails, not warns, when a configured id is the pre-1.31.4 form of a live one, because Kronk rejects a bare id with a 400. Its native `/v1/kronk/*` surface is Kronk's *management* API and requires an **admin** token under every `KRONK_AUTHORIZATION_MODE` except `open` — an inference token is not enough — so losing it is a **soft** failure that degrades to "declare `source:` by hand" rather than marking the backend down.
- `local` — node supervises `llama-server` over loopback. See [`internal/llm/LOCAL_PROVIDER.md`](./internal/llm/LOCAL_PROVIDER.md).
- `vertexai` — Google Vertex AI's OpenAI-compatible surface (Gemini family, gpt-oss MaaS). Authenticates via Application Default Credentials, so the node must run inside a GCP environment that vends ADC (Cloud Run service identity, GKE Workload Identity, GCE service account) or `gcloud auth application-default login` for local dev. There is **no** static API key — short-lived OAuth tokens are fetched and refreshed automatically. Required fields: `llm.vertexai.project`, `llm.vertexai.location` (e.g. `us-central1`), and `llm.vertexai.models[]` declaring each model id (`google/gemini-2.5-flash`, etc.) plus its context window. `/v1/responses` is emulated on top of `/v1/chat/completions` (the buildProvider wires `WrapWithResponsesTranslation` automatically).
- `""` (empty) — no text inference. With `image_llm.provider` set this is **image-only mode**; with `zs.relay_only: true` and no image backend either it is **relay-only mode** (transport-privacy forwarding only — see below). Both providers empty *without* `relay_only` is a misconfiguration and is rejected (the loader promotes it to `openai_passthrough` so the operator gets an actionable `llm.openai.api_key is required` error).

#### Relay-only mode

`zs.relay_only: true` (or `NODE_ZS_RELAY_ONLY=true`) runs the node as a pure transport-privacy relay: both `llm.provider` and `image_llm.provider` empty, no `zs.models` declared, a non-zero `zs.escrow_app_id` required on Algorand (a Solana relay reads the program its `chain` block names). `buildProvider` / `buildImageProvider` return nil, so every prompt-carrying route 404s and only `POST /v1/zs/relay` + the discovery GETs (`/v1/models`, `/v1/zs/details`) are served. The node still loads its operator record from chain and verifies it holds that operator's signing key (anti-impersonation), but `main.go` skips the settlement store/driver/janitor, the ALGO/USD oracle, the built-in tool registry, and the owner-USDC-opt-in precheck — a relay never serves a prompt, so it never settles. The signing-address ALGO-balance check is kept only when `tls.mode: acme` or `tls.ip_sync.enabled` is set (those submit signing-address-funded on-chain txns). The relay route itself ships in every node (it registers whenever a relay directory is available); relay-only mode just means the node serves *nothing else*. See `docs/operator-guide.md#relay-only-operator-mode`.

### Upstream health check

`llm.HealthMonitor` (started by `main.go` alongside the oracle/TEE refreshers) probes the provider every `llm.health_check.interval` (default 30s, `timeout` 5s, `failure_threshold` 2). A healthy probe makes `/v1/zs/details` advertise exactly the models the upstream currently serves — intersected with `zs.models` / `zs.default_pricing` — so a model you declared but the backend isn't loading is hidden (and a reserve for it returns `400 unsupported_model`). After `failure_threshold` consecutive failed probes the backend is "down": `/v1/zs/details` advertises zero models and `/v1/zs/reserve` returns `503 service_unavailable` / `provider_unavailable` until a probe succeeds. `provider: local` / `vertexai` derive their model list from config, so the monitor always reports them available. `/metrics` exposes `zs_provider_healthy` (1/0) and `zs_provider_discovered_models`. Tests that construct a `Server` without a monitor get the pre-monitor behavior (no gating). See `docs/operator-guide.md#upstream-health-check`.

Two Algorand accounts:
- **Owner address** (`zs.owner_addr`) — receives funds. Cold; key NOT on the node.
- **Signing address** (`zs.signing_addr`) — signs tickets and operator-side settles. Hot; private key loaded through the protocol module's `keystore` package. Rotatable independently of the owner address.

The keystore loads via `github.com/TxnLab/zerosignal/go/keystore.LoadFromEnv` — see [`go/keystore/README.md`](https://github.com/TxnLab/zerosignal/blob/main/go/keystore/README.md). The node refuses to start if the keystore doesn't contain `signing_addr`.

`server.write_timeout`, `llm.openai.timeout`, and `llm.vertexai.timeout` must stay `0` (disabled) for long-lived streams.

### TLS

`server.tls.mode` controls how the public listener serves traffic:

- `off` (default) — plain HTTP. Front the node with TLS at a reverse proxy.
- `manual` — load `cert_path` + `key_path` once at startup. Rotate by replacing files and restarting.
- `acme` — provision and renew Let's Encrypt certs via DNS-01 in the background. The challenge is solved against the operator's NFD `u.dns` (the only DNS provider). Requires `algod.network` ∈ {testnet, mainnet} and a non-zero `zs.nfd_app_id` (loaded automatically from the operator box on chain when `zs.escrow_app_id` is set).

`server.tls.ip_sync` is an opt-in background loop that detects the node's public IP address(es) (via `api64.ipify.org` over an IPv4-pinned and/or IPv6-pinned dialer, same as `nfd-dns set-apex auto --ip-version`) and rewrites the `A` and/or `AAAA` record on the operator's NFD whenever they change — at the apex by default, or under the `zs.nfd_record_name` subdomain label when set (so `node1.base.algo.xyz` resolves from `base.algo`'s `u.dns` without owning a segment NFD; the operator URL and ACME cert domain follow the same label). Off by default; enable with `ip_sync.enabled: true`. The per-family knobs `ipv4` / `ipv6` are tri-state: omitted (the default for both) means **auto-detect** — each tick probes both families and publishes `A` and/or `AAAA` for whichever the host actually has a public address on (a family with no public address is the normal case, logged at debug, not warn); explicit `false` never publishes that family; explicit `true` requires it (a sustained detect failure for a required family is logged at warn). `interval` defaults to `1m`, which is also the minimum, and `ttl` defaults to `1m` (kept at the tick interval so a moved IP isn't served from a resolver cache longer than it takes the loop to detect the move); both accept Go duration strings. When both families drift in the same tick the updates fold into a single on-chain transaction. Requires `tls.mode` ∈ {manual, acme} and the same network + NFD preconditions as ACME mode.

The private listener (`/healthz`, `/livez`, `/metrics`) is never wrapped — it's loopback-only by default. See `docs/operator-guide.md` for the full configuration surface and env var equivalents.

## Setup

The node holds **no** long-lived encryption key — request envelopes are sealed
to an in-memory ephemeral age key that rotates on a fixed cadence and is never
persisted (mandatory forward secrecy; there is no `node.key` / `identity_path`).
The only secret to provision is the operator's Ed25519 **signing** mnemonic,
loaded via the protocol module's `keystore` package (env var or cloud secret URL — see
[`docs/operator-guide.md`](./docs/operator-guide.md)).

## Run / build / test

```bash
go run . --config config.yaml          # or set NODE_CONFIG
go build -o zs-node .
go test ./...
go test ./internal/settlement -run TestDriver_Recover  # one group of tests
go test -race ./...
```

### Scale / load tests

Memory-footprint and lock/connection-contention tests for high cardinality
(millions of distinct payers/IPs, ~1K-node relay meshes) live behind a
`//go:build scale` tag, so the normal `go test ./...` and CI runs (both untagged)
skip them entirely. They **measure and report** (bytes-per-entity, per-op
latency, 503 rates, goroutine counts) rather than assert pass/fail. The shared
harness is `internal/scaletest`; the tests cover the rate limiter
(`internal/ratelimit`), the abuse penalty box (`internal/abuse`), the reserve
replay guard / payer funds gate / ticket store, and an end-to-end relay mesh
(`internal/server`).

```bash
make test-scale                                   # modest defaults
SCALE_N=1000000 make test-scale                   # 1M distinct payers/IPs
SCALE_NODES=1000 go test -tags=scale -run TestScale_Mesh_Relay \
  ./internal/server -v -timeout 30m               # full 1K-node relay mesh

# attribute a stall with pprof
go test -tags=scale -run TestScale_Mesh_Relay ./internal/server \
  -mutexprofile mu.out -blockprofile bl.out -memprofile mem.out
go tool pprof mu.out
```

Env knobs: `SCALE_N` (population size), `SCALE_NODES` (mesh size),
`SCALE_WORKERS` (driver concurrency). Heavy runs (1M / 1000 nodes) are opt-in via
these — defaults stay small enough to finish in seconds.

**Update notice.** Before any subcommand or the daemon starts, `zs-node` prints a
one-line "newer version available" hint to **stderr** when a newer release exists
on [`txnlab/zs-node`](https://github.com/txnlab/zs-node), tailored to how it was
installed (`brew upgrade zs-node` / `scoop update zs-node` / the releases page).
It is best-effort and unobtrusive: the network check runs **at most once a day**
(cached under the user cache dir), only when stderr is an interactive terminal
(so it never touches piped/scripted output or OS-service runs under
systemd/launchd), and is skipped for source/`go build` binaries. Disable it with
`NODE_ZS_CHECK_UPDATES=false`.
