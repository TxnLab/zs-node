# Local llama.cpp provider — status

Status tracker for the `LocalLlamaProvider` rollout — what's landed and
what's currently in flight.

> **Looking for operator install/setup?** This file is dev-facing rollout
> tracking. Operator-facing install (Linux/Windows CUDA, macOS Metal),
> config snippets, and capacity planning live in
> [`../../docs/operator-guide.md`](../../docs/operator-guide.md#llm-engine-setup).

## Slice status

| Slice | Status      | Summary |
| ----- | ----------- | ------- |
| 1     | landed      | Single supervised model; OpenAI-shaped `unsupported_endpoint` error for `/v1/responses` |
| 2     | landed      | `/v1/responses` translation layer in `responsestochat/`, applied to any chat-only OpenAI-compatible upstream via `WrapWithResponsesTranslation` — unconditionally for this provider and `vertexai` (`buildProvider` wraps them), opt-in elsewhere via `llm.openai.translate_responses_to_chat`. `LocalLlamaProvider.Response`/`ResponseStream` are unsupported-endpoint stubs: unwrapped, it serves chat only. The translator drops `previous_response_id` + the Responses `reasoning` **request** object and emits an empty top-level `response.id` so clients don't try server-side session continuity against a stateless backend — except `reasoning.effort`, which maps 1:1 onto chat's top-level `reasoning_effort` scalar (carried only when the caller set it, so summary-only / no-reasoning traffic is byte-identical); `reasoning.summary` has no chat analogue and is dropped. It **does** translate the upstream's response-side reasoning — `reasoning_content` (vLLM/SGLang/DeepSeek) and string-shaped `reasoning` (OpenRouter) chat deltas become Responses `reasoning_text` events (item ordered before the message), so a thinking model's CoT still reaches the client on this path; a structured (object) `reasoning` payload is skipped rather than mangled. Leave translation off whenever the upstream implements `/v1/responses` natively (including recent LM Studio — the `lmstudio` provider's default is `false`). |
| 3     | won't do    | Multi-model in this supervised-llama.cpp provider killed: cold-load latency is incompatible with realtime serving. Operators wanting >1 local model use `provider: kronk` (llama.cpp with a real multi-model pool — memory-budget admission, eviction, idle TTL) or `openai_passthrough` against LMStudio/Ollama/vLLM, or run one hayai node per model with this provider. See [§Multi-model deployments](#multi-model-deployments). |
| 4     | not started | HuggingFace pull (`--hf-repo` / `--hf-file`) |
| 5     | landed      | `prompt_tokens_details.cached_tokens` plumbed through `chatUsage` end-to-end; local provider synthesizes from `timings.cache_n` when llama-server doesn't emit the field directly. |
| 6     | landed      | `LocalLlamaProvider.DiscoveredModels` surfaces the operator-declared catalog (id + per-session `context_window`, text-in/text-out modalities) so models declared under `llm.local.models` are visible on `/v1/zs/details` and eligible for `hayai.default_pricing` at reserve time without a duplicate entry in `hayai.model_context_windows`. `hayai.model_context_windows` still wins on overlap — operators can declare a tighter ceiling than the catalog as a defense-in-depth lever. |
| 7     | not started | Per-accelerator Dockerfile matrix + GHA release workflow |
| 8     | landed      | SSE framer factored into `pumpSSEFrames` (`sse.go`), shared by `openai.go`, `local.go` and `vertexai.go`; per-provider frame handling stays in each caller's `deliver` callback. `postJSON` / `postStream` themselves are **not** factored and shouldn't be: they differ in auth (none / bearer / OAuth) and in whether a bounded retry loop applies (only `openai.go`). The Responses emulation this provider used to re-implement is gone too — `buildProvider` wraps it in `WrapWithResponsesTranslation`, so the `stream_options.include_usage` forcing lives in one place. |


## Pinned llama.cpp version

- **Brew formula tested against:** `_TBD_` (record once smoke-tested).
- **llama.cpp upstream SHA:** `_TBD_` (record once smoke-tested).

Slice 4 depends on the pin emitting
`usage.prompt_tokens_details.cached_tokens` on the streaming terminal
chunk. Verify on the chosen pin during slice 4.

## Default decisions baked into slice 1

These were the explicit calls made during slice 1 planning. Revisit if
production data argues otherwise.

- **Single-model only by design.** Multi-entry `llm.local.models` is a
  config error. Original slice 3 added a multi-model router with LRU
  eviction; we killed that (cold-load latency is incompatible with
  realtime serving) and operators now run one node per local model
  instead — see [§Multi-model deployments](#multi-model-deployments).
- **Catalog feeds discovery; `hayai.model_context_windows` is an
  optional override.** The `context_window` declared per model in
  `llm.local.models` is surfaced via `DiscoveredModels` and used by
  `/v1/zs/details` and reserve eligibility (slice 6). Operators only
  need to add a `hayai.model_context_windows` entry when they want to
  cap *below* the catalog value — when present, the override wins.
- **Child stderr → slog `warn`; stdout discarded** unless
  `llm.local.verbose_llama: true`.
- **Loopback `127.0.0.1:0`.** Supervisor picks an ephemeral port via a
  brief listener; the resulting micro-race is absorbed by the
  restart-on-failure backoff.
- **Restart policy hardcoded** at 5 attempts within 60s, then
  permanent failure. Tunable via constants at the top of
  `local_supervisor.go` if production tells us otherwise.
- **Default `binary_path`** is `/usr/local/bin/llama-server` (matches
  the future Dockerfile copy target). macOS dev sets
  `binary_path: /opt/homebrew/bin/llama-server` explicitly.

## Concurrency

`llm.local.parallel_slots` controls llama-server's `--parallel`. When
left at `0` (the default), `buildProvider` substitutes
`hayai.max_active_tickets` so the local engine actually serves the
concurrency the node admits. Set it explicitly to override.

- **`context_window` is per-session.** The supervisor passes
  `-c (context_window * parallel_slots)` to llama-server, which
  divides its KV cache evenly across slots — so each concurrent
  session ends up with exactly the per-session window declared in
  config. This matches what `hayai.model_context_windows` already
  enforces at the reserve layer.
- **`--cont-batching` is auto-enabled** whenever the resolved slot
  count is > 1. There is no sane single-batch multi-slot config.
- **`--parallel`, `-np`, `--cont-batching`, `-c`, and `--ctx-size` in
  `extra_args` are rejected by validation.** The first three are
  derived from `parallel_slots`; `-c`/`--ctx-size` are derived from
  `context_window × parallel_slots`. llama-server takes the *last*
  occurrence of `-c`, so a stray entry in `extra_args` would silently
  override the supervisor's value and break the per-session contract.
- **Hard ceiling (per-session):** `context_window` cannot exceed the
  GGUF's trained max position (`n_ctx_train`) without RoPE scaling.
  The node does not parse GGUF metadata; this is the operator's
  responsibility to keep sane.
- **Hard ceiling (aggregate):** validation rejects configs where
  `context_window × parallel_slots > 4 Mtoken`. This is well above
  realistic single-node deployments (32k × 128 slots, or 131k × 32) but
  catches obvious misconfigs before they OOM the box on first request.

### Memory budgeting note

KV cache memory scales linearly with `context_window × parallel_slots`,
not with `context_window` alone. With auto-derivation, the resolved
slot count comes from `hayai.max_active_tickets` — meaning raising
admission capacity also raises the supervisor's `-c` value. A config
that ran fine at `max_active_tickets: 4` may not fit in memory at
`max_active_tickets: 16`. Concretely, a 32k per-session window with 16
slots reserves a 524288-token KV cache; on a Q4 7B model that's
multiple GB. Watch the `llama-server slot config` log line on spawn
and benchmark against the model's per-token KV size before raising
either knob in production.

The supervisor logs the resolved slot config on every spawn (look for
`llama-server slot config` with `parallel_slots`, `ctx_per_session`,
`total_kv_ctx`, `cont_batching`) so an operator can verify the
derivation in production logs.

## Known limitations

- **Single model per node by design.** Run additional nodes for
  additional models — see [§Multi-model deployments](#multi-model-deployments).
- **No HuggingFace pull** — `model_path` must be a local GGUF (until
  slice 4).
- **No Docker images shipped.** Operators install `llama-server`
  themselves until slice 7.

## Multi-model deployments

The single-model constraint applies **only** to this provider — the
supervised `llama-server` child. Other providers don't have it:

- **`kronk`** is the closest replacement when you specifically want
  llama.cpp: Kronk links `libllama` in-process and adds a real
  multi-model pool (memory-budget admission, eviction, idle TTL) that
  `llama-server` has no equivalent for, so one process serves many
  GGUFs. It is a separate daemon, so the crash isolation this provider
  gives up is preserved. Note that Kronk's model ids are bare GGUF file
  stems, which is why `provider: kronk` (not `openai_passthrough`) is
  required — it is what supplies each model's provenance source.
- **`openai_passthrough`** can point at a multi-model engine
  (LMStudio, Ollama, vLLM, TGI) and serve as many models as the engine
  hosts; model routing happens inside the engine. This is the
  recommended path when you want >1 local model on one host without
  running multiple hayai processes.
- **`vertexai`** lists multiple models in
  `llm.vertexai.models[]` — Google's API multiplexes them server-side.

If you specifically want to use the supervised llama.cpp path for
multiple models (no separate engine daemon to install), run **one node
process per model**. The Hay AI proxy already routes by the request's
`model` field across the operator directory, so two nodes each pinned
to one model compose into a single "this operator serves models X and
Y" surface from the client's perspective.

Operational shape:

- Each node has its own `config.yaml` declaring exactly one entry under
  `llm.local.models`, its own `server.listen` port, and its own
  `hayai.settlement_db_path` (settlement state is per-process; sharing a
  SQLite file across processes is not supported).
- Both nodes can register under the same operator identity — share the
  signing keystore mnemonic between them (each node still mints its own
  in-memory ephemeral encryption key; there is no shared age-key file).
  The proxy treats them as one operator with multiple base URLs.
  Or, if you'd rather isolate billing/settlement, register each as its
  own `operator_id`.
- The settle path is per-receipt, so settlement contention between two
  nodes sharing one signing account is bounded by the
  `signing_account` ALGO balance and algod throughput; budget
  accordingly. See the [keystore README](https://github.com/TxnLab/zerosignal/blob/main/go/keystore/README.md) for the keystore
  loading rules.

Why not multi-model in one node? Cold-loading a swapped GGUF takes
10-30s on consumer hardware (model file → memory → GPU upload → KV
cache alloc), plus a 5s graceful-drain on the evictee. That's
incompatible with realtime chat-completions latency targets, and the
proxy already does the model-routing job at a higher level.

## Running locally on macOS (dev workflow)

```bash
# 1. Install llama.cpp (Metal-enabled binary).
brew install llama.cpp

# 2. Grab a small GGUF for smoke testing (~350 MB).
mkdir -p ~/models
huggingface-cli download Qwen/Qwen2.5-0.5B-Instruct-GGUF \
  qwen2.5-0.5b-instruct-q4_k_m.gguf --local-dir ~/models

# 3. Point node config at the local provider.
cat > node/config.yaml <<'YAML'
hayai:
  operator_id: 1
  max_active_tickets: 4
  ticket_ttl: "5s"
  model_pricing:
    qwen-2.5-0.5b:
      input_rate: 0.15           # USD per 1M input tokens
      output_rate: 0.60          # USD per 1M output tokens
  model_context_windows:
    qwen-2.5-0.5b:
      context_window: 32768
      max_output_tokens: 4096

llm:
  provider: "local"
  local:
    binary_path: "/opt/homebrew/bin/llama-server"
    models:
      - id: "qwen-2.5-0.5b"
        model_path: "/Users/you/models/qwen2.5-0.5b-instruct-q4_k_m.gguf"
        context_window: 32768
        gpu_layers: 99
YAML

# 4. Start the node. Watch for "llama-server ready" + "node starting".
go run ./node --config node/config.yaml

# 5. Smoke a streaming completion.
curl -N http://127.0.0.1:9090/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"qwen-2.5-0.5b","messages":[{"role":"user","content":"say hi"}],"stream":true}'

# 6. Crash recovery: kill -9 the child; the node restarts it.
pkill -9 llama-server
# Re-run the curl; expect either a brief model_unavailable then success,
# or success on the first retry.

# 7. Graceful shutdown: SIGTERM the node; child reaped within ~5s.
pkill -TERM -f zs-node
pgrep llama-server   # should print nothing
```
