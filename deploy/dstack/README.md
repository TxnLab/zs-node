# Attested `zs-node` on dstack (Phala Cloud)

Rung 1: **attested passthrough** — the node decrypts inside a measured Intel TDX
CVM and forwards to exactly one named upstream, whose handling of the prompt it
either confirms per response or appraises as an enclave of its own.

> Your prompt is readable by exactly one party — the named upstream — under their
> zero-retention terms. The node operator is not that party and cannot become it.

**That sentence is the xAI shape, and it is not the only one.** Set
`tee.upstream_attestation` and the upstream is an ACI/1 gateway that attests its
own enclave, which this node verifies before it serves. The honest claim is then
different in kind rather than stronger: the prompt is readable inside **three**
measured enclaves on three codebases — this CVM, the gateway's, and the model's
GPU CVM — and on no operator's disk. Say the number, not "nobody". Which model
answered is not measured, and any root-shell channel you conceded caps what the
measurement pins. See [`../../docs/tee.md`](../../docs/tee.md).

Operator-facing setup lives in [`../../docs/tee.md`](../../docs/tee.md). This file
is the deployment recipe for the files in this directory.

## Files

| File | Role |
|---|---|
| `docker-compose.yaml.example` | **The measured artifact, and it carries the configuration.** dstack hashes it into RTMR3. Do not copy it by hand — run `zs-node tee compose`, which writes these exact bytes with the release image digest filled in. |

There is no `Dockerfile` and no `config.yaml` here any more — see below.

**You do not need this repository to deploy.** The file is `go:embed`ed into the
`zs-node` binary, so `zs-node tee compose` writes it wherever the binary runs. That
is the supported route, and it also means the bytes you deploy are provably the
bytes the release was built from rather than two people reading the same tag.

**The committed file carries an all-zeros image digest, and no other value can go
there.** Embedding puts the compose inside the binary, the Dockerfile copies that
binary into a `FROM scratch` image, and so the compose's bytes are an input to that
image's digest — a file naming the digest of the image built from a tree containing
that file is a sha256 fixpoint, not merely stale. `zs-node tee compose` resolves the
real digest from the registry at the only moment it is knowable. A real digest
committed here would be a defect: it could only ever name the *previous* release,
and it would name it for the whole life of the next one.

## What is measured and what is not

dstack hashes the compose into RTMR3 **verbatim, before `${VAR}` substitution**.
That one detail decides the whole layout:

- **Literal text in the compose is measured.** So the configuration rides there,
  as a `NODE_CONFIG_YAML` block scalar, and every value the rung-1 claim depends
  on is covered by the attestation.
- **Values dstack injects for declared env names are not.** Which is exactly
  right for a key. The compose measures the *names* (they become
  `allowed_envs` in the measured document), so a reader learns which secrets
  exist and no more.

This is the **opposite** of Confidential Space, where `container.env` is
published and therefore attested — do not port that recipe here.

### Why the config is no longer baked into an image

The earlier recipe `COPY`d `config.yaml` into a derived image. It was correct
about the requirement — the configuration has to be inside the measurement — and
wrong about the mechanism, because it conflated dstack's *encrypted env channel*
(genuinely unmeasured) with *literal env text in the compose* (measured).

The cost was structural: every operator built their own image, so every operator
had a distinct image digest and therefore a distinct `compose_hash`. Nothing
could enumerate those, so a verifier's allowlist did not scale past a handful of
hand-blessed nodes. Now one published release image serves everybody, and a
verifier checks the compose's **content** instead of looking a per-deployment
hash up in a list.

Two things fall out of it that are worth having on their own: your configuration
is something a payer can **read** rather than an opaque image layer, and there is
no per-operator build step to get wrong.

## Deploy

```bash
# 1. Write the node config. --tee dstack-tdx fits it to this compose and, for a
#    Tinfoil router or xAI, writes the tee: block (../../docs/tee.md, "A Tinfoil
#    router as the upstream"). The key is read for the probe and not written.
#    --node-id is the operator page's "next id": the node is registered after
#    this deploy (see "Registration ordering").
export NODE_LLM_OPENAI_API_KEY=...
zs-node init --tee dstack-tdx --base-url https://inference.tinfoil.sh/v1 \
  --operator-id <id> --node-id <next id> --no-chain --config config.yaml
zs-node doctor --config config.yaml --no-chain

# 2. Write the measured artifact with that config in its NODE_CONFIG_YAML block
#    and the PUBLISHED release digest — the same digest for every operator —
#    resolved from the registry for you. The image is built reproducibly in CI,
#    so anyone can rebuild the tag and confirm: use release-docker.yml's
#    settings (SOURCE_DATE_EPOCH, rewrite-timestamp, provenance off) and
#    BuildKit image in a fresh builder, and for v0.38.0 and earlier run
#    BuildKit as linux/amd64, like the release runner. For releases after
#    v0.42.0 the digest also carries signed build provenance in Sigstore's public
#    log. Pin the release workflow and the tag, or any workflow in the repo
#    passes:
#      gh attestation verify oci://ghcr.io/txnlab/zs-node@<digest> \
#        --repo TxnLab/zs-node --deny-self-hosted-runners \
#        --signer-workflow TxnLab/zs-node/.github/workflows/release-docker.yml \
#        --source-ref refs/tags/vX.Y.Z
#    Use --image <ref> instead if this machine cannot reach ghcr.io.
zs-node tee compose --config config.yaml

#    After a config change, re-run the same command: the block is replaced and
#    the image kept. Without --config, a re-run VERIFIES the file instead of
#    overwriting it, and tells you if an edit moved the skeleton digest. That is
#    the only check that catches the silent failure described below before you
#    pay for a CVM. Editing the block by hand also works: change nothing outside
#    it but `image:` — see below.
zs-node tee compose

# 3. Secrets — never in the measured block, never in an image.
cat > .env.secrets <<'EOF'
NODE_LLM_OPENAI_API_KEY=...
OPERATOR_SIGNING_MNEMONIC=...
# Optional, and only on the CPU shape: the image route's key, if you serve a
# dedicated image model. NODE_IMAGE_LLM_OPENAI_API_KEY is declared in the
# compose either way, so supplying it here is not a compose edit.
EOF

# 4. Deploy with an EXPLICIT release OS image, --no-dev-os, and --listed
#    (see below for all three).
phala deploy \
  --name zs-node-1 \
  --compose docker-compose.yaml \
  --image dstack-0.6.5 \
  --no-dev-os \
  --listed \
  --instance-type tdx.small \
  -e .env.secrets

# 5. Confirm you are actually published. Expect `"listed": true` — the grep
#    prints `false` just as readily, and prints nothing at all if the CLI
#    renames or re-nests these fields, so read the values.
phala cvms get --cvm-id zs-node-1 --json \
  | grep -E '"(listed|public_tcbinfo|public_sysinfo|public_logs)"'
```

**`--listed` is what lets a payer check you against Phala instead of against your
own word, and it defaults to OFF.** With it, your deployment gets a page at
`https://trust.phala.com/app/<your-app-id>` — Phala's independent re-verification
of the same quote, event log and OS image your node publishes — and the browser
client links payers straight to it from the attestation badge. Without it that
link goes nowhere.

**Get it right the first time, for the same reason as `--name`.** `listed` is in
Phala's force-new column (see "Get `--name` right the first time" below), so
adding it later is not a software update — it is a *new CVM*, with a new
`app_id`, a new gateway hostname, and a `baseUrl` to re-register on chain. A
`phala deploy --cvm-id` is precisely the path that cannot flip it.

Step 5 confirms the state you are actually in, which is worth a line because
neither direction is visible from your side. An omitted `--listed` on an
in-place update *inherits* what the CVM already had rather than re-applying the
default, so a routine redeploy will not silently un-list you — but that is the
CLI's current merge behavior, not a documented guarantee, and the check costs
nothing. You are looking for `"listed": true`; the grep matches `false` just as
happily, so read the value rather than the presence of output.

The three `--public-*` flags default **on** and are worth leaving on. They are
what make `https://<your-app-id>-8090.<gateway-domain>/` answer — Phala's own
node-information page, showing your running containers and TCB info, which the
client offers as a second link beside the trust center. Turning them off costs
you that link and nothing else: the trust-center link is `--listed`'s, and the
attestation is unaffected either way.

**Change only the two spans, and that includes the comments.** The compose file is
a published artifact with your configuration written into it, not a template. A
verifier lifts out the `image:` reference and the `NODE_CONFIG_YAML:` block body and
hashes *everything else as text* — comments, key order, indentation, quoting. In
particular the `phala deploy` block inside the compose file's header is a reference
copy: personalize the one *above*, not that one.

Two details of *how* the two spans are cut, because both bite in the direction of a
surprise refusal rather than a surprise pass. The image line must be a bare
`image: <ref>` — a quoted reference or a trailing `# comment` is not recognized as
the image span at all, so it stays in the hashed text *and* the file reads as
declaring no image. And a tab anywhere in a line's leading whitespace is refused
outright rather than merely mismatching, because YAML forbids tab indentation and
its presence makes "indented deeper than the key" ambiguous — which is the rule
that decides where your config block ends.

**That comparison is live, and it fails silently.** Both the proxy and the browser
client carry the published release skeletons and match your document against them,
so a reformatted file is refused — but nothing on your side reports it: the deploy
succeeds, the node boots, the quote verifies, and payers route elsewhere.

Three things report it, in the order you will meet them:

1. **`zs-node tee compose`, re-run over your edited file** — before you deploy. It
   recomputes the skeleton and names both digests when they differ.
2. **The node itself, at boot.** In `tee.mode: dstack-tdx` it compares the compose
   dstack actually measured against the release value it was built with, and WARNs
   (`this CVM's measured compose is not the published release`). It never refuses
   to start — a payer can add an unpublished build to its own release lists (below),
   and a fleet mid-rollout legitimately has two valid skeletons in flight.
3. **`zs-proxy tee inspect <your-node-url> --chain`** — the verdict from the other
   side (see [`../../docs/tee.md`](../../docs/tee.md)).

**Editing your config is free, and that is exactly what the release lists are for.**
Your config is one of the two spans lifted out before hashing, so a change moves
`compose_hash` — the digest of this whole document — while leaving the skeleton
digest untouched. The node re-publishes a new document and a verifier reads it; you
tell nobody. Before the release lists existed, `compose_hash` *was* the gate, each
proxy operator hand-pasted yours into their `trusted_compose_hashes`, and every
config edit invalidated all of those entries at once.

**"Free" means the whole `NODE_CONFIG_YAML` block, not just the two `EDIT ME`
placeholders** — the lift is the block scalar's entire body. `max_active_tickets`,
`ticket_ttl`, `refresh_interval`, your models and rates, and any node-config key the
example does not show at all are yours to set; redeploy with `phala deploy --cvm-id`
and no verifier notices. The two `EDIT ME` markers are the ones you *must* fill in
(they fail at startup if left), not the only ones you *may*. What is genuinely fixed
inside the block is smaller and is called out line by line there: `tee.dataflow`, the
`llm.openai.base_url`, `debug_dump_errors` and any image route are the rung-1 claim
and refuse to start if weakened; the `builtin_tools` block is yours to set either way
(the tools run only when a caller asks for them); the drain timings, the
`0.0.0.0` listen, `tls.mode: "off"`, `ip_sync` off and the `/data` paths are
load-bearing but enforced by nothing, so breaking one leaves a node that looks
healthy while truncating paid responses or overwriting its registered `baseUrl`.

**The one thing in the `environment:` mapping you cannot add to is the secret list.**
The `${VAR}` names sit at the same indent as `NODE_CONFIG_YAML:`, so the block-scalar
walk stops before them and they are part of the hashed skeleton. One more `${VAR}`
than the document you were handed de-routes you — and that is the check that stops
the unmeasured env channel becoming a general override path for any `NODE_*` setting.

Which names are published is therefore a release decision, not yours. The CPU shape
declares `NODE_LLM_OPENAI_API_KEY`, `NODE_IMAGE_LLM_OPENAI_API_KEY`,
`OPERATOR_SIGNING_MNEMONIC` and `ZS_MNEMONIC_URLS`; the GPU shape drops the text key,
since its engine is on loopback and needs no credential. Leaving one unsupplied is
fine — but note that a declared name arrives as an EMPTY string rather than as
absent, and an empty value still overrides, so a declared key blanks the matching
setting in `NODE_CONFIG_YAML` rather than deferring to it.

That rigidity is deliberate. Nothing enumerates what is forbidden in the compose —
no rule says "no host bind mounts", "no `privileged`", "no second service", "no
`entrypoint` override" — because each is text the published file does not contain,
and so is refused by construction. Enumerating them instead would put a YAML parser
on both sides of the network, and two parsers disagreeing about anchors or duplicate
keys would have a browser and a proxy reach opposite verdicts on identical evidence.
If you need a shape this file does not allow, that is a change to the release: open
an issue rather than editing around it.

**Editing the config is an ordinary in-place update.** `phala deploy --cvm-id`
moves `compose_hash` and leaves `app_id` and the gateway hostname alone, so the
`baseUrl` you registered on chain stays correct and a verifier simply re-reads
the new document from the node. Under the old recipe the same edit meant a
rebuild, a push, and a new digest to paste.

**Deploy with an explicit `--image`.** Auto-selection picked `dstack-dev-0.5.9` on
2026-08-25, and every attestation claim verifies *identically* on a dev image while
its hardening guarantees do not hold. The proxy's `trusted_os_images` allowlist is
what ultimately catches this; the flag is what stops you shipping it. Payers refuse
`dstack-0.5.9`, `dstack-0.5.12` and `dstack-0.6.1` too, which are off the trusted
list because Phala's earlier KMS, whose root key leaked, keyed the nodes on them.
They also check the KMS a node's boot record names, so after moving a node to
`dstack-0.6.5`, read the `key-provider:` line of `zs-proxy tee inspect <url>`.
For the same reason, leave out `--kms`: payers accept only Phala's current KMS,
and any other, an on-chain one included, has a root key of its own. The
compose header's own `phala deploy` copy leaves the image out, because it is
part of the skeleton and an image named there would go stale with the trusted
list; `zs-node tee compose` prints the current command.

**Deploy with `--no-dev-os`, or the CLI puts YOUR ssh key in the CVM.** Without it,
`phala deploy` searches `~/.ssh/{id_rsa,id_ed25519,id_ecdsa,id_dsa}.pub`, takes the
first that exists, and appends it to the deployment as `DSTACK_AUTHORIZED_KEYS` —
which Phala's pre-launch script writes to root's `authorized_keys` inside the CVM.
You get no prompt and no output saying so; the only visible trace is that name
appearing in the measured `allowed_envs`, which is how it was found. An attested node
whose operator holds a root shell is not making the claim the attestation implies, so
this is not a hardening preference. (`--ssh-pubkey` is the deliberate form of the same
thing, via `/dstack/user_config`; don't use it here either.)

**Get `--name` right the first time.** A rename is in the force-new column and moves
the `app_id`, and therefore the gateway hostname you are about to register. A
software update (`phala deploy --cvm-id`) does *not* move it.

## Registration ordering

The node never self-registers, and `preflight.LoadOperatorFromChain` refuses to start
without both the operator and node boxes — but `createNode`'s `baseUrl` is the gateway
hostname, which does not exist until the first deploy. So:

1. Deploy. The container crash-loops on the missing node box. **Expected, not a defect.**
2. Read `app_id` from the deploy output.
3. `createNode` at operator.zerosignal.ai with
   `baseUrl = https://<app-id>-9090.<gateway-domain>`.
4. The restart loop clears on its own.

## Telling the proxy what to trust

A quote's signature says "some software in a real TEE asked me to sign these bytes".
Only matching its **measurement** against a reference says *which* software — and
that is what the whole key-binding guarantee rests on, because `report_data` is
signed blindly.

**There is nothing to configure.** `zs-proxy` ships the release lists preset —
`trusted_compose_skeletons`, `trusted_node_images`, and
`enforce_compose_skeleton: true` — so a payer verifies a dstack node running a
published release out of the box. A release newer than those lists is recognized by
its signed record, which the node serves with its evidence. The node fetches the
record from GitHub, so allow it outbound HTTPS to `api.github.com` and
`tmaproduction.blob.core.windows.net`. The node publishes the `app_compose` preimage
(proto 9.6) and refuses to mint evidence where the document and the measurement
disagree, so the verifier re-derives `compose_hash` itself and then matches the
document's **content** against the release. To see the verdict for your own node:

```bash
zs-proxy tee inspect https://<app-id>-9090.<gateway-domain> --chain
```

`trusted_compose_hashes` still exists, but it **narrows** rather than substitutes:
a payer who sets it routes only to the specific deployments whose whole-document
digest they have pinned, *and* those deployments must still match a published
release. It is for a payer who wants a hand-vetted set, not a way onto the
network without one. Read the value off the node with:

```bash
curl -s https://<app-id>-9090.<gateway-domain>/v1/zs/attestation | jq -r .event_log \
  | jq -r '.[] | select(.event=="compose-hash") | .event_payload'
```

```yaml
zs:
  tee:
    trusted_compose_hashes: ["<compose-hash>"]
```

Routing TEE-required traffic to a node running an **unpublished** build is the
other direction, and pinning a hash does not get you there. That payer keeps the
release match on and adds the build to its own release lists; see
[Unpublished shapes](#unpublished-shapes) below.

**The OS image is separate.** `trusted_os_images` ships preset with the production
dstack guest images, in the SDK that both the proxy and the browser client run — the value is
identical for every operator on a dstack release and names Phala's guest image
rather than anyone's software, so there was nothing for an operator to decide.
On the proxy, setting it replaces the preset, and setting it to `[]` refuses every
node; the browser client can only add to it.

**An empty allowlist verifies nothing** — deliberately. Read as "accept anything" it
would make an unconfigured proxy accept a quote from any CVM running any image, which
is precisely the check being skipped, while looking exactly like the feature working.

The OS-image check is **required in production**, not optional hardening: without it a
node can present a valid quote taken on a dev OS image and pass every other check. Since
it now ships preset there is nothing to add — but setting `trusted_os_images: []` turns
it off, and that is the setting with no visible symptom.

### The scaling limit, and how it was removed

It used to read: each operator bakes their own config, so each has a distinct image
digest and therefore a distinct `compose_hash`, and a config-file allowlist does not
scale past a small, known set of nodes.

That bound is gone, because the thing being allowlisted changed. `compose_hash` is
`sha256(app_compose)` exactly, and the document is recoverable from the node itself —
so a verifier re-derives the hash from the published preimage and then checks the
document's **content** (the image digest is a published release, `allowed_envs` names
only secrets, no operator-authored boot hook, and so on). What remains enumerable is a
per-**release** list, not a per-deployment one.

A payer doesn't need an update for each release either. The node serves its release's
signed record, and the payer checks it against the Sigstore keys its SDK pins.

## Maintaining the trust values (maintainers, not operators)

Three values gate a dstack node, they move on three different cadences, and the
first two live in two repositories (this one and `zerosignal`) with nothing executable
spanning them. Getting one
out of step de-routes the fleet **silently** — the deploy succeeds, the quote
verifies, and payers go elsewhere with nothing logged on the operator's side. So the
whole job is knowing which of the three you just moved.

| Value | Moves when | Lives in |
|---|---|---|
| **Compose skeleton digest** | the compose template changes **outside** the two lifted spans (a comment counts) | `node` `ReleaseComposeSkeletonDigest` (computed), the release record, `proto` `attest.TrustedComposeSkeletons` |
| **Node image reference** | every published `zs-node` release | the release record, `proto` `attest.TrustedNodeImages` |
| **dstack OS image digest** | Phala ships a guest image | `proto` `attest.TrustedDstackOSImages` |

The first two reach payers in the **release record**: `release-docker.yml` signs one for
each release once a maintainer approves it, and every node serves its own (zerosignal's
[SPEC.md](https://github.com/TxnLab/zerosignal/blob/main/SPEC.md) §3e "Release records").

Each `proto` list has a TypeScript twin in `ts/src/attest/trust-lists.ts`, generated
from the Go file; proto CI fails while it is stale. Both SDKs read their own copy, so
`zs-proxy` and the browser client hold the same lists.

All three lists are maintained **by hand**. For the first two, `release-allowlist.yml`
does the copying when you run it, and
[`RELEASE.md`](../../RELEASE.md#tee-release-allowlists) says which releases need it. The
lists append and never replace, so older releases stay routable through a rollout —
which is the point, and also why a wrong entry is never noticed by anything going red.

**Merging is not delivery.** A payer has a new list entry only once it runs an SDK
release carrying it: a `zerosignal` release, then the pin bumps in `zs-proxy` and the
client. That holds up nothing for a release with a record. An OS image has none, so
until a payer's SDK lists it, that payer refuses every node on it, silently.

> **All of this covers BOTH shapes, and the pairing is a table rather than a flag.**
> `dstack.Shapes()` returns `ShapeCPU` and `ShapeGPU`, each pairing one embedded document
> with the skeleton digest payers hold for it, and every consumer ranges over it: the gate
> tests, `zs-node tee compose` (`--gpu` selects; verification reads the shape off the file
> and needs no flag), the boot self-check (`IsReleaseSkeletonDigest`, a SET — comparing a
> GPU node against the CPU constant made it warn on every boot), and `release-allowlist`,
> which signs both into the release record. A release therefore publishes **two** skeletons
> and one image.
>
> The one asymmetry that matters: the GPU document has three `image:` lines and only the
> **first** is lifted, so the engine's and the holder's digests are inside the skeleton.
> `TestGPUSidecarsAreInsideTheSkeleton` asserts the inverse of what the CPU test asserts —
> swapping a sidecar MUST move the digest. If it ever stops doing so, an operator can run
> any engine behind an unmoved measurement, and the engine is the process that sees
> plaintext prompts.

### When the compose template changes

Only edits **outside** the `image:` line and the `NODE_CONFIG_YAML:` block body count;
a comment counts, and so do key order, indentation and quoting. Editing the config
block's own comments is free and moves nothing.

```bash
$EDITOR deploy/dstack/docker-compose.yaml.example
go test ./deploy/dstack/          # fails, and prints the new digest
```

`TestSkeletonDigestIsTheReleaseValue` is the gate. Take the digest it reports, put it
in `ReleaseComposeSkeletonDigest` (`deploy/dstack/compose.go`) **in the same commit**,
and re-run until green. Do not write the digest into the compose file itself — the
comments are inside the hashed text, so a file stating its own skeleton digest changes
that digest by stating it and no value converges.

Cutting a `v*` tag then publishes it in that release's record.

**Before you change a compose that operators run, check that the lists hold its digest,
in an SDK release payers run.** A record names only its own release's skeletons, so an
operator who keeps the old compose and takes the new image is recognized only through the
lists. If they don't hold it, every payer refuses that node. Its log warns at boot, and
payers report nothing. To add it, run `release-allowlist.yml` on the tag that shipped it
([`RELEASE.md`](../../RELEASE.md#tee-release-allowlists)), or copy the values yourself:

```bash
go run ./cmd/release-allowlist print -image ghcr.io/txnlab/zs-node@sha256:<index digest>
# prints skeleton_digest= and node_image= ; append both, above the
#   `zs-node-release-list: …` markers in zerosignal's go/attest/releases.go
# then, in a clone of TxnLab/zerosignal, regenerate the TypeScript lists in the same PR:
cd go && go test ./attest -run TestTrustListTwinVectors -update-trust-lists
```

Those markers are load-bearing: the tool inserts immediately above them and **fails**
rather than no-ops if one is missing, duplicated, or in the wrong list. A skeleton
digest written into the image list is never equal to any image reference, so every
node running that release is refused with nothing logged anywhere.

### When a release is published

A binary-only release moves the **image digest** and leaves the skeleton alone — that
is why the two lists are separate, and why merging them would churn every operator's
compose on every binary release.

`release-docker.yml` signs the release record after the image is pushed. The job waits
for a reviewer of the `trusted-release` environment, and the next job runs a payer's
own check on what was signed. A prerelease tag gets no record. See
[`RELEASE.md`](../../RELEASE.md#tee-release-record).

Nothing adds the release to the lists. `release-allowlist.yml`, run by hand on the tag,
opens a pull request into `zerosignal` with whichever of the two values it lacks,
regenerating the TypeScript twin in the same pull request. It runs
`go test ./deploy/dstack/...` first, so a compose that moved without its constant
being updated publishes nothing; it cross-checks the supplied digest against the
registry through `zs-node tee compose --version <tag>`, which also asserts the
manifest is a **multi-arch index** (a per-architecture digest is equally well-formed
and is refused by every payer). It never merges — the values still arrive through a
human review and an SDK release, which is the property confidential mode is sold on. It
defaults to `dry_run: true`, which opens nothing.

`BASE_BRANCH` in that workflow is `main`, so the PR it opens lands on the branch
`zerosignal`'s `main` ruleset covers and the path is a reviewed one. Check it again
if either the branch or the ruleset moves: a base branch the ruleset doesn't target
takes the automation outside the review requirement.

### When Phala ships an OS image

Nothing automates this one, and it is the check with no visible symptom if it drifts:
it is the only thing that catches a quote taken on `dstack-dev-*`, where every other
check in the chain passes identically while the platform's hardening guarantees do
not hold.

```bash
phala os-images                   # DEV: yes marks the ones that must NEVER be listed
```

The vendor publishes images before 0.6.0 as `Dstack-TEE/meta-dstack` releases and
0.6.0 onward as `mkosi-os-v*` releases of `Dstack-TEE/dstack`, whose `image-hashes.txt`
lists the `os_image_hash`.

Take the production image's digest and append it to zerosignal's
`attest.TrustedDstackOSImages` (`go/attest/osimages.go`), name its release asset in the
live test's `assets` table, regenerate the TypeScript twin
(`go test ./attest -run TestTrustListTwinVectors -update-trust-lists`) and the compose
vectors (`go test ./attest -run TestComposeVectors -update-compose`), and update
`internal/tee/dstackprobe.sh`'s `ds_os_image_hash` here. To confirm the value against real
evidence rather than a listing, deploy a canary CVM on the new image and read the
**replayed** measurement:

```bash
zs-proxy tee inspect https://<app-id>-9090.<gateway-domain>
#   measurements (replayed from the event log)
#     os-image-hash:  <digest>   (not on zs.tee.trusted_os_images)
```

That line is the value to add, and its trust note is how you confirm the addition
landed. The self-reported `os_image_hash` on `/Info` is a hint, not the authority —
never copy a measurement out of a node's own self-report.

**Then verify the addition against the vendor, because nothing else can.** Apart from
the probe script, every other copy is generated from `osimages.go` — the TypeScript
twin and the compose vectors — so the default suites check that the copies agree, never that the value is
right: **a digit wrong in `osimages.go` is a digit wrong everywhere, with every test
green**. A wrong
value refuses every node on that image silently, and the refusal looks like a
dev-image rejection rather than a typo.

```bash
cd proto/go && go test -tags osimageslive -timeout 60m -run TestLive_TrustedOSImages ./attest/
```

It checks each trusted digest against `digest.txt` in the vendor release **and**
against `sha256(sha256sum.txt)` — the second is the one worth having, since
`sha256sum.txt` commits to `ovmf.fd`, `bzImage`, `initramfs.cpio.gz` and
`metadata.json`, the last carrying the dm-verity `rootfs_hash`. So the single measured
number transitively fixes firmware, kernel, initramfs and every byte of the rootfs.
It also reads that `metadata.json` and fails on `is_dev: true`, so a dev image cannot
be allowlisted by a misread DEV column. Adding an image without naming its release
asset in that test fails it, rather than leaving the new value quietly unverified.

Build-tagged and out of the default suite on purpose: these values move on Phala's
schedule, so a vendor outage or a retired asset must not redden a build that has
nothing to do with them. It is slow, because some archives put a rootfs of up to
~500MB ahead of the small files. It does **not** establish that the downloaded
artifact is the one that booted — that is `sha384(initramfs.cpio.gz)` against the RTMR2
"Linux initrd" event digest, needing the full download plus a capture from that image
(done on `dstack-0.5.9`, open on every image trusted today).

The existing digest also appears in captured test fixtures (`testdata/attest/` and
`go/zs/tee/testdata/` in TxnLab/zerosignal, and this repo's `internal/tee/dstackprobe.sh`). Those pin the
*captured* evidence and must not be edited when adding a new image; they move only
when the capture is retaken.

## The stated costs

- **`previous_response_id` continuation does not work.** Under
  `dataflow: attested_passthrough` the node forces `store: false` even when a caller
  explicitly asks for `store: true` — the operator owns the upstream account, so
  upstream retention is otherwise exactly the channel through which they read prompts
  back with every attestation claim still literally true.
- **The retention tier is `upstream_confirmed`, not `tee_attested`.** The prompt does
  leave the node; `tee_attested` claims it does not. What attestation adds on top —
  that the forwarding behaviour is inside the measurement — rides the posture block
  instead of inflating a tier whose meaning is fixed.
- **~180s to drain, platform-imposed.** `stop_grace_period` does not own that window.
  The node's drain timings are set to sum to 165s, inside the 170s `stop_grace_period`;
  the 350s defaults would be killed mid-drain.

## Rung 2 — weights in the CVM — is `docker-compose.gpu.yaml.example`

`dataflow: sealed_local` runs the weights inside the CVM and is the stronger claim:
posture `plaintext_terminates: in_enclave`, retention `tee_attested`, no upstream named
at all. The shape is **three services** in this same document: the node, a digest-pinned
engine sharing one network namespace with it, and an inert third container that holds
that namespace. The engine is inside the measurement exactly as the node binary is, and
off the gateway because it binds loopback — and, secondarily, because the daemon refuses
to create a container that both publishes a port and joins another's namespace.

**Neither of them owns that namespace; a third, inert service does.** `network_mode:
service:X` resolves X's sandbox at container creation and Docker rebuilds it whenever the
**owner** restarts, stranding every joiner in a namespace that no longer exists — and
nothing recovers from that on its own, because the stranded process is healthy and
`restart: always` never fires for it. Both real services restart in normal operation (the
node until its on-chain record exists; the engine on a GPU fault — observed 2026-09-02 as
NVRM Xid 31), so ownership sits on a `registry.k8s.io/pause` container that does nothing
and cannot fail. With both real services joining, the daemon also refuses either of them a
`ports:` list at all — but read that as a second line of defence, not the guarantee: the
holder still carries a ports list and nothing polices it, so the engine's loopback bind
(`KRONK_WEB_API_HOST`) is what keeps its admin API off the gateway.

Two things this section used to say are no longer true, and both are worth correcting
rather than deleting, because they are the obvious assumptions:

- **The weights do not have to be baked into the image.** The old reasoning was that a
  downloaded weight file sits outside the measurement and could be swapped behind a
  passing attestation. What closes that is not baking but *provenance*: the engine is
  inside the measurement, so the content digest it reports for the artifact it loaded is
  evidence rather than a claim, and the node cross-checks it against the digest the
  source repository publishes (`weights_digest_trust: runtime_attested` +
  `weights_registry_match: matched`). Baking a multi-GB artifact into every release was
  the cost of not having that chain.
- **Decode speed is not the constraint it was.** That paragraph assumed a CPU
  `tdx.large`, where single-digit tok/s collides with the ~180s drain ceiling. On
  `h200.small` it does not.

What it costs instead: the engine's and the holder's digests are **inside the skeleton**.
`attest.ExtractComposeSkeleton` lifts the **first** `image:` and no other, so the node
image still varies per release while every later one is preserved verbatim — and each is
required to be digest-pinned (`ErrComposeUnpinnedSidecar`), since a preserved mutable tag
would preserve nothing. `zs-node` must therefore stay the **first service in the
document**: reordering hands the release-image check the engine's reference and moves the
skeleton, which is what lets the rule work without a YAML parser. Two consequences: this
shape's release skeleton is a **distinct value** from the single-service one
(`ReleaseComposeSkeletonDigestGPU`), and bumping the engine or the holder is a
release-level event rather than an operator-local edit.

Emit it with `zs-node tee compose --gpu`, and verify with the same command minus the flag —
verification reads the shape off the file. A payer needs no special configuration: both
skeletons ride the normal release lists.

### Unpublished shapes

A shape that is **not** a published release — a spike, or a shape mid-development —
reaches a payer's TEE-required traffic only through that payer's own release lists, which
only a `zs-proxy` payer has; the browser client cannot add one. A node is *attested* only
when its compose matched a release, so the match stays on and the payer adds this build's
two values next to the shipped ones. The entries apply to every node, not only this one:

```yaml
zs:
  tee:
    # Setting a list REPLACES the shipped one: copy the shipped values from
    # `zs-proxy config print-effective --config ""` (which ignores your config
    # file), then add this node's. Refresh the copy after each proxy upgrade.
    trusted_compose_skeletons: ["<each shipped digest>", "<this shape's skeleton digest>"]
    trusted_node_images:       ["<each shipped image>", "<this node's image reference>"]
```

Read both values off the node itself rather than computing them locally:

```bash
zs-proxy tee inspect <base-url> --chain
```

Per-deployment pinning (`enforce_compose_skeleton: false` and `trusted_compose_hashes`
naming the document's compose-hash) still lets the evidence verify, so the node shows as
verified. It never makes the node attested, so the node receives no TEE-required traffic
that way.

### Why an inert third container, in detail

`network_mode: service:X` resolves X's network sandbox at container *creation*, and Docker
builds a **new** sandbox every time the owner restarts. The asymmetry is the whole point: a
joiner re-resolves the owner's current sandbox on each of its own starts and costs nobody
anything, while an owner restart strands every joiner in a namespace that no longer exists.
Verified both directions on Docker 29.7.2 by watching `SandboxKey` across a restart.

Both real services restart in normal operation, so neither can hold it. Both were tried:

- **Node owns.** It exits on every boot until its on-chain record exists, and again
  whenever the engine is not yet listening. The first restart orphaned the engine
  permanently.
- **Engine owns.** On 2026-09-02 a GPU MMU fault (NVRM Xid 31, `FAULT_PDE` on GPC0) killed
  it, `restart: always` brought it back, and rebuilding its sandbox orphaned the node — which
  kept reporting `running` and serving nothing for six minutes. The node's own log said only
  `dial tcp 127.0.0.1:11435: connect: connection refused`, which reads like an engine problem
  and is not; the decisive evidence was the Xid line and veth churn on the serial console.

The holder is `registry.k8s.io/pause`, the container Kubernetes puts in every pod: a small
static binary that calls `pause(2)` and reaps orphans. Nothing in the running binary can
fail. Its **pull** can, though, and that is a new dependency — both real services
`depends_on` it, so a CVM that cannot reach `registry.k8s.io` starts neither.

Two further details worth having before editing any of it:

- **The daemon's `ports:` refusal happens at container CREATION, not parse time.**
  `docker compose config` accepts a document with both `ports:` and `network_mode: service:`
  and exits 0, so a config-only check is not evidence.
- **A holder restart looks nothing like the failure this shape replaced.** Both joiners hold
  a reference to the same namespace, so the kernel keeps it alive and the two stay in it
  together — `lo` is untouched and the node reaches the engine as before. What they lose is
  `eth0`. So the tell is the inverse of the engine-owns one: loopback fine, everything
  external broken — `self-eviction check inconclusive (chain read failed)` every five minutes
  beside a gateway serving empty replies. Nothing self-heals, because a transport error is
  inconclusive to the self-watch, so no process exits and `restart: always` never fires.
  Recovery is a CVM restart, which recreates all three through compose and moves no
  measurement.

### The engine's pinned environment

Two of the engine's env values are workarounds for third-party behaviour, each failing in a
way that looks like something else. The third entry below is a value that is deliberately
**absent**, which is easier to undo than either of the other two.

- **`KRONK_PROCESSOR: cuda`** — runtime selection is silent (one INFO line). On a CPU host
  it chose `vulkan` with no Vulkan device present, loaded that bundle happily, then
  nil-dereferenced on the first FFI call, surfacing as an opaque HTTP 500 minutes after a
  clean boot. An explicit value is strict, so a wrong pin fails at startup where the log
  says so.
- **`KRONK_AUTHORIZATION_MODE: open`** — the integrity endpoint shares the admin grant, and
  it is the entire source of the `runtime_attested` weights digest. Safe only because of the
  loopback bind beside it.
- **`KRONK_LIB_VERSION` is deliberately unset**, and that is the *verified* configuration
  rather than the lazy one. Kronk downloads its native llama.cpp bundle at startup, and since
  v1.32.5 the version it asks for is baked into the binary as a complete pin —
  `<tag>@sha256:<manifest-digest>`, today `b11017@sha256:4a91c860…`. That digest is inside the
  engine's image digest, and therefore inside the measurement. Leaving the variable unset is
  what makes the baked pin apply. Setting a **bare tag** undoes it, and how loudly depends on the
  tag: one the publisher issued digests for degrades quietly, to whatever digests the release host
  serves beside the assets — a damaged-download check, not a substituted-download check — while one
  from before the manifests (`b10639`, which this compose used to pin) has no digests to fall back
  to at all, so verification errors and the engine aborts at startup. If a bump is ever forced,
  carry the full pin from `https://hybridgroup.github.io/llama-cpp-builder/version.json`, and
  verify it with `GET /kronk/libs/installs` plus one real completion — `b10751` installs
  cleanly and then aborts inside `load_tensors` with `GGML_ASSERT(!ml.no_alloc) failed`.

**The bundle used to be this rung's known gap; Kronk closed it in v1.32.5.** Through v1.32.3 the
engine verified that download with nothing — no checksum, no signature, nowhere in the fetch
path — so the compose pinned the engine's *image* while the native library that actually
executes inference was pinned by nothing we measure. What ships now: the publisher issues a
per-release digest manifest, yzma checks the manifest bytes against the pin *before decoding
them* and each asset's sha256 as it downloads (nothing is extracted on a mismatch), and Kronk
aborts startup rather than serving an unverified bundle —
`kronk init blocked because llama.cpp runtime verification did not succeed`. Verification is on
by default (`lib-verify-enabled`), and a pinned version makes it mandatory rather than
best-effort.

**So the `kronk-data` volume is still unmeasured and that is no longer a hole.** It still
shadows the image's copy of the library once Docker seeds it; what changed is that the digest
that library must have lives inside the measurement, and the engine will not run without it.
On a **fresh** volume the seeded copy is the image's own, so nothing is downloaded at all and
the boot log reads `already installed`.

**Upgrading an existing volume does not require recreating it**, and the distinction is worth
getting right because recreating one means re-pulling every gigabyte of weights. An on-disk
library *older* than the engine's baked version — which is what this compose's old `b10639` pin
produced — loses the version comparison, so the engine replaces it in place and verifies the
replacement. The failing shape is a library *newer* than the baked version, which an engine
running unpinned could have left: the comparison then keeps what is on disk, the "already
installed" short-circuit fires, and post-install verification finds a copy with no install record
and aborts. Nothing else does, and with no shell into the CVM the only remedy is a new volume.

Not included: **GPU attestation**. `POST /v1/AttestGpu` 404s on the `dstack-nvidia-0.5.x`
line — that surface is `dstack.guest.v1`, which ships in 0.6 — so the evidence is
CPU-TEE plus an engine measured by its image digest. That is sufficient for
`runtime_attested` weights, which is the point of the rung; it is not a GPU
confidential-computing claim, and nothing here should be read as one.
