#!/usr/bin/env bash
# Driver for the Phala / dstack probe. Run subcommands instead of copying phala
# invocations out of a document — backslash continuations do not survive a
# terminal copy, which is why this file exists (same lesson as csprobe.sh).
#
#   ./dstackprobe.sh build       # go test -c + docker build (linux/amd64)
#   ./dstackprobe.sh push        # push to the registry and PRINT THE DIGEST
#   ./dstackprobe.sh create      # phala deploy from dstackprobe.compose.yaml
#   ./dstackprobe.sh list        # which CVMs exist
#   ./dstackprobe.sh teepods     # Phala HOST machines + their images (pin with TEEPOD_ID=)
#                                # NB "teepod" is Phala's host, NOT a zs-node
#   ./dstackprobe.sh logs [-f]   # container stdout, SCOPED to $CVM
#   ./dstackprobe.sh serial      # boot/kernel/compose — works if the container never started
#   ./dstackprobe.sh attest      # Phala's own attestation view, as a cross-check
#   ./dstackprobe.sh url         # the public URL Phala assigned (check 12)
#   ./dstackprobe.sh curl <url>  # check 12: inbound reachability, verdict included
#   ./dstackprobe.sh summary     # JUST the verdicts + finding lines (start here)
#   ./dstackprobe.sh save        # write the big === BEGIN … === blocks to testdata/
#   ./dstackprobe.sh stop        # check 9: SIGTERM window — read logs right after
#   ./dstackprobe.sh window      # print the last observed SIGTERM+Ns line
#   ./dstackprobe.sh restart     # check 11: volume persistence (2nd boot answers it)
#   ./dstackprobe.sh findings    # extract every === BEGIN ... === block
#   ./dstackprobe.sh update      # ship a new build IN PLACE (keeps app_id + URL)
#   ./dstackprobe.sh stability   # check 13, fully automatic: rebuild w/ a new
#                                # digest, update in place, prove the URL held
#   ./dstackprobe.sh env-stability  # check 15: does an ENV-ONLY update move any
#                                # measurement? (value-only, then a new key)
#   ./dstackprobe.sh ssh-probe <host>  # check 14 host half: is the ssh key the
#                                # CLI installs actually reachable?
#   ./dstackprobe.sh recreate    # delete + create — NEW app_id, NEW hostname
#   ./dstackprobe.sh cleanup     # delete the CVM
#   ./dstackprobe.sh measure [label]  # boot-chain registers of $CVM into
#                                # testdata/ds_measurements/<label>/
#   ./dstackprobe.sh matrix [grid]    # create → measure → delete per grid row
#                                # (default internal/tee/dstackprobe.grid)
#   ./dstackprobe.sh report      # which registers move with image / size / pinned host
#   ./dstackprobe.sh mdiff <a> <b>    # the boot events that differ between two runs
#
# Boot-chain grid: which of MRTD and RTMR0-2 a verifier could pin per image.
# Build and push first, like any run; then the grid creates, measures and
# deletes one CVM per row, and `report` says which registers are a function of
# the image:
#
#   ./dstackprobe.sh build && ./dstackprobe.sh push
#   ./dstackprobe.sh matrix                 # asks before the first paid boot
#   ./dstackprobe.sh mdiff 0512-small 0512-large   # when RTMR0 moves, which event
#
# Typical CPU run — the whole point is that the two live checks (12 and 9) need
# the process ALIVE, and an expired serve window costs a whole deployment:
#
#   ./dstackprobe.sh build && ./dstackprobe.sh push
#   ./dstackprobe.sh recreate
#   ./dstackprobe.sh logs            # wait for "serving for 45m0s"
#   ./dstackprobe.sh curl            # check 12
#   ./dstackprobe.sh restart         # check 11 — second boot answers persistence
#   ./dstackprobe.sh stop            # check 9
#   sleep 20 && ./dstackprobe.sh window
#   ./dstackprobe.sh findings        # everything to bring back
#
# URL-stability run (check 13) — needs a CVM already up from the run above, and
# is otherwise unattended. Nothing to time, nothing to curl by hand:
#
#   ./dstackprobe.sh stability
#
# Backdoor run (checks 14 and 15). Deploy ONCE WITHOUT --no-dev-os to reproduce
# the finding, then once WITH it to confirm the flag is the fix. Do not skip the
# dirty half: a clean deployment cannot distinguish a working detector from one
# that never fires.
#
# BUILD AND PUSH FIRST — not optional here, unlike the runs above. Checks 14
# and 15 are new TESTS, so a probe image predating them emits none of their
# output, and env-stability reads the measured surface from inside the guest.
# Skipping the rebuild costs ~15 minutes (each in-place update is ~4) and ends
# in a verdict drawn from the control plane alone, which is the one source that
# cannot see the disagreement check 15 is looking for.
#
#   ./dstackprobe.sh build && ./dstackprobe.sh push
#   NO_DEV_OS=0 ./dstackprobe.sh recreate   # dirty: the CLI ships ~/.ssh/*.pub
#   ./dstackprobe.sh logs                   # wait for 'serving for'
#   ./dstackprobe.sh summary                # check 14 should FAIL here
#   ./dstackprobe.sh url                    # then, against the :9090 host:
#   ./dstackprobe.sh ssh-probe <host>       # check 14 host half
#   ./dstackprobe.sh env-stability          # check 15 (needs the CVM up)
#   ./dstackprobe.sh recreate               # clean: check 14 should PASS
#
# GPU run (h200.small is $4.80/hr — delete it as soon as the log has what you need):
#   CVM=dstackprobe-gpu INSTANCE_TYPE=h200.small EXPECT_GPU=1 ./dstackprobe.sh recreate
#   CVM=dstackprobe-gpu EXPECT_GPU=1 ./dstackprobe.sh gpucclogs   # GPU CC mode (nvidia-smi conf-compute)
#
# Sidecar run (check 16 — can a second service share the node's network
# namespace, so an in-CVM engine keeps its own process AND a loopback URL):
#   ./dstackprobe.sh build && ./dstackprobe.sh push
#   EXPECT_SIDECAR=1 ./dstackprobe.sh recreate
#   ./dstackprobe.sh logs        # wait for 'serving for'
#   ./dstackprobe.sh summary     # read the DS_SIDECAR lines
#   ./dstackprobe.sh url         # then, from OUTSIDE, confirm the engine port is
#                                # unpublished: curl the :11435 host — it must fail.
# Runs on tdx.small; no GPU needed to answer it.
#
# Run from the repository root.

set -euo pipefail

# Public registry by default. The probe is a throwaway and pushing it public
# avoids the DOCKER_AUTH_CONFIG dance a private GHCR pull needs inside a CVM —
# one less thing to debug on a first run. Override for a private registry:
#
#   REGISTRY=ghcr.io/<you> ./dstackprobe.sh build && REGISTRY=ghcr.io/<you> ./dstackprobe.sh push
#
# These three govern BUILD AND PUSH. What the CVM actually pulls is PROBE_IMAGE
# in $ENVFILE, and until 2026-08-26 nothing connected the two — so setting
# REGISTRY here while a PROBE_IMAGE from another probe sat exported in the shell
# deployed that other image, and the only symptom was a registry `unauthorized`
# 78 seconds into a paid CVM boot. cmd_envfile now derives PROBE_IMAGE from
# ${IMAGE}:${TAG} and refuses any digest belonging to another repo; cmd_create
# regenerates a stale $ENVFILE rather than reusing it. Keep that link intact.
REGISTRY="${REGISTRY:-ghcr.io/txnlab}"
REPO="${REPO:-dstackprobe}"
# The IMAGE tag. Unrelated to the `/v2/` in a registry URL, which is the Docker
# Registry HTTP API version and appears in every pull, and unrelated to
# csprobe.sh's own TAG default of v2.
TAG="${TAG:-v1}"
IMAGE="${REGISTRY}/${REPO}"

CVM="${CVM:-dstackprobe-cpu}"
# tdx.small (1 vCPU / 2 GB, $0.058/hr) — the probe runs no inference, so the
# smallest CPU SKU is ample and an hour of it is pennies. The GPU run is
# h200.small at $4.80/hr, which is why Stage B is short-lived and deleted the
# moment its log has what you need. `phala instance-types` lists the rest.
INSTANCE_TYPE="${INSTANCE_TYPE:-tdx.small}"
SERVE_FOR="${SERVE_FOR:-45m}"
EXPECT_GPU="${EXPECT_GPU:-}"
# Check 16. The compose ALWAYS deploys the dsengine service now, so this only
# decides whether TestDS_SidecarLoopback asserts or reports. Leave it unset for
# an ordinary run and the check skips; a run meant to answer the sidecar
# question must set it, or a dsengine that never started reads as a pass.
EXPECT_SIDECAR="${EXPECT_SIDECAR:-}"

# PIN THE OS IMAGE. Omitting --image lets phala auto-select, and measured
# 2026-08-25 it selected dstack-dev-0.5.9 — a DEV image, whose hardening
# guarantees do not hold. Nothing else in the evidence reveals that: the quote,
# RTMR3 replay, compose-hash and report_data binding all verify exactly as they
# would on production. `phala os-images` lists the DEV column; pick one with
# DEV=no. Use the nvidia variant for the GPU run.
#
# GPU IS A DIFFERENT IMAGE LINE, and this pair is the trap. `phala os-images`
# carries GPU support only on the nvidia variants, which as of 2026-10-19 stop
# at 0.5.12 while the plain line goes on to 0.6.x (0.6.4 and 0.6.5 as of
# 2026-11-20) — so a GPU run needs BOTH a
# different name and a different hash. They are two variables that
# must move together, and half-overriding them is silent in the worst direction:
# check 2b would assert the CPU image's hash on a GPU CVM and fail with a
# message about os_image_hash that says nothing about the real mistake, after
# the boot is already paid for. So the name is the source of truth and the hash
# is DERIVED from it, with an explicit override still honoured.
ds_default_os_image() {
  if [ -n "${EXPECT_GPU:-}" ]; then echo "dstack-nvidia-0.5.12"; else echo "dstack-0.6.5"; fi
}
OS_IMAGE="${OS_IMAGE:-$(ds_default_os_image)}"
# The hash the probe asserts os_image_hash against (`phala os-images`). Add a
# row when Phala ships an image; an unknown name with no explicit hash is a hard
# refusal rather than a guess, because the guess would be "the last one I knew".
ds_os_image_hash() {
  case "$1" in
    dstack-nvidia-0.5.12) echo "91fd5d69ccee3e5ea4f2aeb8c9b632c4358c4ecfc29ba1aa6fb1e402af209829" ;;
    dstack-0.6.4)         echo "feff3645893ad910d4f0e06d8f553cf80a7c9fede2ce0698fa63116283260366" ;;
    dstack-0.6.5)         echo "4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623" ;;
    *) return 1 ;;
  esac
}
if [ -z "${OS_IMAGE_HASH:-}" ]; then
  OS_IMAGE_HASH="$(ds_os_image_hash "$OS_IMAGE")" || {
    echo "error: no known os_image_hash for OS_IMAGE=${OS_IMAGE}." >&2
    echo "       Run \`phala os-images\` and pass it explicitly:" >&2
    echo "         OS_IMAGE=${OS_IMAGE} OS_IMAGE_HASH=<hash> $0 …" >&2
    echo "       (or add the row to ds_os_image_hash). Refusing to guess: an" >&2
    echo "       inherited hash makes check 2b assert the WRONG image, after the" >&2
    echo "       boot is paid for." >&2
    exit 1
  }
fi
# A GPU run on a non-GPU image boots fine and answers 404/501 from
# /v1/AttestGpu — i.e. it looks exactly like the CPU-only result that is a
# POSITIVE finding elsewhere. Catch it here, where it costs nothing.
if [ -n "${EXPECT_GPU:-}" ]; then
  case "$OS_IMAGE" in
    *nvidia*) ;;
    *) echo "error: EXPECT_GPU is set but OS_IMAGE=${OS_IMAGE} is not a GPU image." >&2
       echo "       \`phala os-images\` marks GPU support in its own column; pick a" >&2
       echo "       GPU=yes row (dstack-nvidia-*). Without one /v1/AttestGpu answers" >&2
       echo "       404/501, which is indistinguishable from the CPU-only result that" >&2
       echo "       check 7 treats as a PASS — so this would read as 'the platform has" >&2
       echo "       no GPU evidence' rather than 'you booked the wrong image'." >&2
       exit 1 ;;
  esac
fi
# Optional: pin the physical HOST (`$0 teepods`). Capacity is per-host, so a GPU
# provision failure is usually "not on the host the scheduler picked" rather
# than "nowhere". Called TEEPOD_ID and not NODE_ID on purpose — in this repo a
# "node" is a zs-node with an on-chain node_id, and reusing the word here would
# make it mean two things in one tree. Maps to phala deploy --node-id.
TEEPOD_ID="${TEEPOD_ID:-}"

# Check 17 — the real inference engine, GPU run only.
#
# Kronk's published CUDA image. Resolved to a DIGEST before deploy for the same
# reason PROBE_IMAGE is: a floating tag makes compose_hash move under us, and
# here it would also mean the thing whose measurement we are arguing about is
# not actually pinned. Kronk publishes per-accelerator tags (latest-cpu,
# -cuda, -vulkan, -rocm, -all); only -cuda is right for an H200.
ENGINE_IMAGE_TAG="${ENGINE_IMAGE_TAG:-ghcr.io/ardanlabs/kronk:latest-cuda}"
ENGINE_IMAGE="${ENGINE_IMAGE:-}"
# The model check 17 pulls and serves. EMPTY SKIPS THE CHECK rather than failing
# it, so the GPU compose stays deployable for a GPU-only question with no
# inference in it — but a GPU run meant to answer the weights-digest half must
# set it, or check 17 passes by not looking.
ENGINE_MODEL="${ENGINE_MODEL:-}"
# Gated HuggingFace repos only. Delivered encrypted; its VALUE is not measured,
# but its KEY is already in the GPU compose either way.
KRONK_HF_TOKEN="${KRONK_HF_TOKEN:-}"

# The two ports, named once. NOT knobs — they mirror values that live in the
# compose files (`ports: 9090:9090`) and in the Go probe (dsSidecarProbeAddr,
# dsEngineBaseURL), and changing one here changes nothing there. They are
# variables so the outside-the-CVM checks cannot disagree with each other about
# which port they are asserting on, which is precisely how check 12 came to
# curl port 8000: the URL was read from the control plane instead of built.
PROBE_PORT=9090   # the ONE port the compose publishes; check 12 dials it
ENGINE_PORT=11435 # Kronk's default bind; check 16 asserts it does NOT answer

# Two measured artifacts, one per run shape — see the header of the GPU file for
# why the nvidia device reservation cannot live in the CPU one. EXPECT_GPU is the
# selector rather than INSTANCE_TYPE because the instance type is a Phala SKU
# name that will grow entries (b300.*, h100.*), and a selector that has to be
# taught each new name fails by silently deploying the CPU artifact to a GPU CVM.
COMPOSE="internal/tee/dstackprobe.compose.yaml"
if [ -n "$EXPECT_GPU" ]; then
  COMPOSE="internal/tee/dstackprobe.gpu.compose.yaml"
fi
ENVFILE="${ENVFILE:-.dstackprobe.env}"

die() { echo "error: $*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "$1 not on PATH"; }

# The pushed digest for THIS repo, out of however many names the local image
# carries. `index .RepoDigests 0` is wrong and looks right: one image pushed
# under several names accumulates one RepoDigest per name, in no guaranteed
# order, so index 0 returns whichever sorts first. Observed 2026-08-26 with a
# byte-identical probe pushed four ways — index 0 was ghcr.io/pbennett/csprobe,
# which then tripped cmd_envfile's own repo assertion. Match the repo instead.
ds_repo_digest() {
  # `|| true` IS THE CONTRACT, not defensiveness. Every caller treats an empty
  # result as a real state and says so in its own comment — "an unbuilt or
  # pruned local image yields nothing", "PROBE_IMAGE unset and ${IMAGE}:${TAG}
  # has no pushed digest", "adopting the freshly pushed digest". Without it,
  # `set -o pipefail` promotes grep's exit 1 (no matching RepoDigest) past
  # `head` to the caller's assignment and errexit kills the run first, so every
  # one of those messages is unreachable and the operator sees a bare exit 1
  # with NO output at all.
  #
  # Measured 2026-09-01: with Docker Desktop stopped, `dstackprobe.sh envfile`
  # exited 1 silently instead of printing its "run: $0 build && $0 push" hint —
  # docker not running is the single likeliest way to reach this, so the
  # unreachable branch was the one written for the most common mistake.
  docker inspect --format='{{range .RepoDigests}}{{println .}}{{end}}' "${IMAGE}:${TAG}" 2>/dev/null \
    | grep "^${IMAGE}@sha256:" | head -1 || true
}

# Resolve the engine tag to the digest the CVM will actually run.
#
# WHY RESOLVE RATHER THAN DEPLOY THE TAG. Same reason PROBE_IMAGE is pinned: a
# tag makes compose_hash move under us between deploys. It matters more here,
# not less — the argument this whole run exists to test is "the engine's image
# digest in the measured document is what makes its weights report evidence",
# and a floating tag means the document pins nothing.
#
# The INDEX digest, not a per-platform manifest. The CVM is linux/amd64 and
# resolves the index itself; pinning a platform manifest would make the compose
# undeployable from an arm64 laptop to an amd64 CVM. Same call the node's own
# Dockerfile FROM pin documents.
ds_engine_digest() {
  local tag="$1" d
  d="$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$tag" 2>/dev/null)" || return 1
  case "$d" in sha256:*) echo "${tag%%:*}@${d}" ;; *) return 1 ;; esac
}

# The build id cmd_build bakes in when BUILD_ID is unset: a hash of the probe
# source and its Dockerfile. A CHANGE HINT, not a build fingerprint — it does
# not cover the rest of what goes into the binary.
ds_src_build_id() {
  local sha=(shasum -a 256)
  command -v shasum >/dev/null 2>&1 || sha=(sha256sum)
  echo "src-$(cat internal/tee/dstack_probe_test.go internal/tee/dstackprobe.Dockerfile \
    | "${sha[@]}" | cut -c1-12)"
}

# Refuse to deploy a local image built from different source than the tree.
#
# THE GAP THIS CLOSES, measured twice. cmd_create's digest check compares the
# env file against the LOCAL image, so it catches "you rebuilt but the env file
# still pins the old digest" — and cannot see "you never rebuilt at all". Then
# build+push+recreate all report success, the CVM re-deploys the previous
# binary, and a newly added check simply never runs. It reads as the PLATFORM
# not doing the thing, which is the expensive way to be wrong: on 2026-08-31 a
# whole two-service run was spent before the log's own line numbers gave it
# away (the deployed binary's TestDS_ServeAndSignalWindow was ~600 lines from
# where the source has it).
#
# Deliberately compares the baked ZS_DS_BUILD_ID rather than mtimes: it is the
# value already in the image, needs no registry call, and is what the surface
# line reports, so a mismatch here and a mismatch in the log mean the same
# thing.
ds_assert_image_matches_source() {
  # An explicit BUILD_ID is the stability run forcing a distinct digest on
  # purpose, so the source hash is not what is baked in and disagreement is
  # expected rather than stale.
  [ -z "${BUILD_ID:-}" ] || return 0

  local baked=""
  baked="$(docker inspect --format='{{range .Config.Env}}{{println .}}{{end}}' \
    "${IMAGE}:${TAG}" 2>/dev/null | grep '^ZS_DS_BUILD_ID=' | head -1 | cut -d= -f2- || true)"
  # No local image, or one built before the arg existed: nothing to compare.
  # The digest and pullability checks still run, so this stays advisory rather
  # than becoming a second way to block a legitimate deploy.
  [ -n "$baked" ] || return 0

  local want=""
  want="$(ds_src_build_id)"
  if [ "$baked" = "$want" ]; then
    # Fresh locally — now the OTHER half, which is the one that actually bit on
    # 2026-08-31. `docker build` does not populate RepoDigests; only a push
    # does. So a build-then-recreate leaves ds_repo_digest EMPTY, cmd_create's
    # staleness check skips itself on exactly that condition ("an unbuilt or
    # pruned local image yields nothing"), the env file keeps its previous pin,
    # and the CVM re-deploys the OLD image while build and recreate both report
    # success. The freshness guard above cannot see it either: the local image
    # is genuinely current, it just is not the one that will be pulled.
    [ -n "$(ds_repo_digest)" ] && return 0
    die "${IMAGE}:${TAG} matches this tree but has never been PUSHED.

  There is no registry digest for it, so \$ENVFILE keeps whatever it pinned
  before and the CVM would boot the previous image — with build and recreate
  both reporting success. Push first:

    $0 push && $0 recreate"
  fi

  die "${IMAGE}:${TAG} was built from DIFFERENT source than this tree.

    image  ZS_DS_BUILD_ID = ${baked}
    source ZS_DS_BUILD_ID = ${want}

  Deploying it would boot a CVM running an older probe, where a check you just
  added does not exist — and its absence from the log reads exactly like the
  platform refusing to do the thing. Rebuild and push first:

    $0 build && $0 push && $0 recreate"
}

cmd_build() {
  # GOOS/GOARCH are NOT optional: the CVM is amd64/linux and a host-native build
  # on a Mac yields a darwin/arm64 binary that fails at exec with "exec format
  # error" — after you have already paid to boot a CVM.
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go test -c -tags dstackprobe -o dstackprobe ./internal/tee/
  # BUILD_ID is baked in as an image env var and stands in for "a new commit
  # hash in the container" on the stability run, where `stability` passes an
  # explicit value to force a distinct digest. The default is a hash of the
  # probe source and Dockerfile ONLY — not of everything that goes into the
  # binary — so treat it as a change hint, never as a build fingerprint.
  local build_id="${BUILD_ID:-}"
  [ -n "$build_id" ] || build_id="$(ds_src_build_id)"
  docker build --platform=linux/amd64 --build-arg "ZS_DS_BUILD_ID=${build_id}" \
    -f internal/tee/dstackprobe.Dockerfile -t "${IMAGE}:${TAG}" .
  echo "build_id=${build_id}"
  rm -f dstackprobe
  echo "built ${IMAGE}:${TAG}"
  echo
  echo "sanity-check it locally before pushing — this catches an arch mismatch"
  echo "and a broken ENTRYPOINT for free:"
  echo "  docker run --rm --platform=linux/amd64 ${IMAGE}:${TAG} \\"
  echo "    -test.v -test.timeout=60s -test.run 'TestDS_(ForkExec|Environment)'"
  echo "expect: ForkExec PASS; Environment PASS on uid but noting no dstack socket."
}

cmd_push() {
  # Preflight the registry login. Without this the failure surfaces as docker's
  # raw "denied"/"unauthorized", which does not say WHICH registry, that GHCR
  # needs write:packages specifically, or that a fresh GHCR package is private
  # by default and a CVM therefore cannot pull it anonymously.
  local host="${IMAGE%%/*}"
  case "$host" in
    *.*|localhost*) ;;                      # a real registry host
    *) host="docker.io" ;;                  # bare "user/repo" => Docker Hub
  esac
  # No daemon liveness check here on purpose: `docker push` already reports an
  # unreachable daemon clearly, and the obvious probe for it —
  # `docker system info | grep -q .` — is actively WRONG under `set -o pipefail`.
  # grep -q exits at the first match and closes the pipe, docker takes SIGPIPE,
  # and the pipeline reports non-zero, so the check fires on a perfectly healthy
  # daemon. Do not reintroduce it.
  if ! grep -q "\"$host\"" ~/.docker/config.json 2>/dev/null; then
    echo "warning: no stored credential for ${host}." >&2
    echo "  GHCR:       gh auth refresh -h github.com -s write:packages" >&2
    echo "              gh auth token | docker login ghcr.io -u <you> --password-stdin" >&2
    echo "  Docker Hub: docker login" >&2
    echo "  Then re-run. Note a NEW GHCR package is PRIVATE by default — the CVM" >&2
    echo "  cannot pull it anonymously until you flip it to Public, or you pass" >&2
    echo "  DOCKER_AUTH_CONFIG through the compose env." >&2
  fi
  docker push "${IMAGE}:${TAG}"
  # The digest is what pins the image in the compose, and the compose is what
  # dstack hashes into RTMR3 — so a floating tag here would make compose_hash
  # move under us and defeat check 2 entirely.
  local d
  d="$(ds_repo_digest)"
  [ -n "$d" ] || die "could not read a ${IMAGE}@sha256:… digest; is the push complete?"
  echo "$d"
  echo
  echo "No export needed — 'create'/'envfile' derive this from ${IMAGE}:${TAG} and"
  echo "REFUSE a digest belonging to any other repo. Set PROBE_IMAGE by hand only to"
  echo "deploy a digest you did not just build, and expect it to be checked."
}

# The canary for check 3. Generated fresh per deployment and NOT baked into the
# image, because the image digest is itself one of the artifacts the probe
# searches — a constant would make that search trivially self-satisfying.
cmd_envfile() {
  # PROBE_IMAGE is the ONLY thing that decides what the CVM actually runs, and
  # until 2026-08-26 it was taken from the ambient environment with no check at
  # all. REGISTRY/REPO/TAG govern build and push; PROBE_IMAGE governs the
  # deployment; nothing tied the two together. A PROBE_IMAGE left exported from
  # the GCP probe therefore deployed ghcr.io/txnlab/csprobe from a
  # REGISTRY=ghcr.io/pbennett build, and the only symptom was `unauthorized`
  # from the registry 78 seconds into the CVM's boot — a paid-for deployment
  # spent on a stale shell variable. Derive it, then assert it.
  # An EXPORTED PROBE_IMAGE defeats the staleness repair, which is worse than
  # the hazard the assertions below were written for. cmd_create's fix for a
  # stale pin is to delete $ENVFILE and regenerate — but regeneration lands
  # here, and here an exported value wins, so the same stale digest is written
  # straight back. The loop is silent and survives any number of recreates.
  # Measured 2026-08-31: an env file pinning ghcr.io/pbennett/dstackprobe
  # @f4e1ded6 outlived a rebuild, a push and two recreates while the local
  # image sat at @fd3358b7, and the CVM kept booting a probe binary ~600 lines
  # older than the tree.
  #
  # So a regeneration explicitly asked for by cmd_create IGNORES the export.
  # A direct `$0 envfile` still honours it: deploying a digest you did not just
  # build is the one legitimate use, and the assertions below still check it.
  if [ -n "${DS_DERIVE_IMAGE:-}" ] && [ -n "${PROBE_IMAGE:-}" ]; then
    echo "note: ignoring exported PROBE_IMAGE=${PROBE_IMAGE}"
    echo "      (regenerating a stale env file — deriving from ${IMAGE}:${TAG} instead)"
    PROBE_IMAGE=""
  fi
  if [ -z "${PROBE_IMAGE:-}" ]; then
    PROBE_IMAGE="$(ds_repo_digest)"
    [ -n "$PROBE_IMAGE" ] || die "PROBE_IMAGE unset and ${IMAGE}:${TAG} has no pushed digest for ${IMAGE}.
  The local image may exist but have been pushed only under other names — a digest
  is per repo, so another repo's entry is not usable here.
  Run: $0 build && $0 push"
    echo "derived PROBE_IMAGE from ${IMAGE}:${TAG}"
  fi
  # The assertion the missing link needs. A digest for a DIFFERENT repo is the
  # exact failure above, and it is invisible until the CVM tries to pull.
  case "$PROBE_IMAGE" in
    "${IMAGE}@sha256:"*) ;;
    "${IMAGE}:"*)
      die "PROBE_IMAGE is tag-pinned (${PROBE_IMAGE}).
  A floating tag makes compose_hash move under us and defeats check 2 — pin the digest:
    $0 push   # prints it" ;;
    *)
      die "PROBE_IMAGE points at a DIFFERENT image than this script builds.
    PROBE_IMAGE = ${PROBE_IMAGE}
    expected    = ${IMAGE}@sha256:…   (REGISTRY=${REGISTRY} REPO=${REPO})
  This is usually a stale export from another probe. Fix with:
    unset PROBE_IMAGE && $0 build && $0 push" ;;
  esac
  local canary=""
  # KEEP_CANARY holds it across a rewrite so the stability run changes exactly
  # one thing (the image digest). A fresh canary would not move compose_hash —
  # env is delivered encrypted, separately from the compose — but leaving a
  # second variable in the experiment invites exactly the "was it the env?"
  # doubt this check exists to remove.
  if [ -n "${KEEP_CANARY:-}" ] && [ -f "$ENVFILE" ]; then
    # `|| true` — see ds_pick. An env file that exists but carries no canary
    # line makes grep exit 1, pipefail promotes that past head/cut to the
    # assignment, and errexit kills the run BEFORE the fallback below. Measured:
    # a silent `EXIT=1` with no output and the file left untouched.
    canary="$(grep '^ZS_DS_PROBE_CANARY=' "$ENVFILE" | head -1 | cut -d= -f2- || true)"
  fi
  [ -n "$canary" ] || canary="zs-canary-$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat > "$ENVFILE" <<EOF
PROBE_IMAGE=${PROBE_IMAGE}
ZS_DS_PROBE_CANARY=${canary}
ZS_DS_SERVE_FOR=${SERVE_FOR}
ZS_DS_EXPECT_GPU=${EXPECT_GPU}
ZS_DS_EXPECT_SIDECAR=${EXPECT_SIDECAR}
ZS_DS_EXPECT_OS_IMAGE=${OS_IMAGE_HASH}
EOF
  # THE GPU KEYS ARE WRITTEN ONLY ON A GPU RUN, and that is not tidiness.
  # dstack's app_compose carries allowed_envs, so an env KEY is part of the
  # hashed document while its VALUE is not — measured 2026-08-28, where adding
  # one key moved compose_hash from 39cacbce… to 498dda5b… and grew app_compose
  # by exactly the key's own bytes. Writing these unconditionally would move the
  # CPU artifact's measurement without any change to the CPU compose file, which
  # is the most confusing possible way to invalidate a capture.
  if [ -n "$EXPECT_GPU" ]; then
    if [ -z "${ENGINE_IMAGE:-}" ]; then
      ENGINE_IMAGE="$(ds_engine_digest "$ENGINE_IMAGE_TAG")" || die \
"could not resolve ${ENGINE_IMAGE_TAG} to a digest.
  Needs \`docker buildx imagetools\` and network access to the registry.
  Pin it by hand instead:  ENGINE_IMAGE=ghcr.io/ardanlabs/kronk@sha256:… $0 recreate"
      echo "resolved ENGINE_IMAGE from ${ENGINE_IMAGE_TAG}"
    fi
    case "$ENGINE_IMAGE" in
      *@sha256:*) ;;
      *) die "ENGINE_IMAGE is tag-pinned (${ENGINE_IMAGE}).
  A floating tag makes compose_hash move between deploys and leaves the engine's
  measurement pinning nothing — which is the claim this run exists to test." ;;
    esac
    cat >> "$ENVFILE" <<EOF
ENGINE_IMAGE=${ENGINE_IMAGE}
ZS_DS_ENGINE_MODEL=${ENGINE_MODEL}
KRONK_HF_TOKEN=${KRONK_HF_TOKEN}
EOF
  fi
  chmod 600 "$ENVFILE"
  echo "wrote $ENVFILE (canary ${canary:0:20}…)"
}

cmd_create() {
  need phala
  # Regenerate when the env file names a different image, rather than the old
  # `[ -f "$ENVFILE" ] || cmd_envfile`, which reused whatever was on disk. That
  # made a wrong PROBE_IMAGE STICKY: once written, every subsequent create and
  # recreate deployed it again, and changing REGISTRY had no effect at all.
  #
  # TWO WAYS TO BE STALE, and only the first used to be caught. A wrong REPO is
  # loud (the pull 401s or the probe behaves like a different program), but a
  # stale DIGEST in the right repo is silent and worse: build + push + recreate
  # all report success while the CVM re-deploys the previous binary, so a newly
  # added check simply never runs and reads as "the platform doesn't do that".
  # Measured 2026-08-28: two dirty deploys spent chasing a missing DS_SURFACE
  # line that the deployed image could not emit. cmd_stability never hit it
  # because it sets PROBE_IMAGE explicitly after pushing.
  if [ -f "$ENVFILE" ]; then
    # `|| true` — see ds_pick. Without it an env file carrying no PROBE_IMAGE
    # line aborts the run here, which makes the `*)` branch below UNREACHABLE:
    # that branch exists precisely to repair this case, and it even prints
    # `${have:-<nothing>}`, so the code plainly expects empty to be possible.
    local have; have="$(grep '^PROBE_IMAGE=' "$ENVFILE" 2>/dev/null | head -1 | cut -d= -f2- || true)"
    local local_digest; local_digest="$(ds_repo_digest)"
    case "$have" in
      "${IMAGE}@sha256:"*)
        # Only when docker can actually resolve one. An unbuilt or pruned local
        # image yields nothing, and treating that as "stale" would wipe a
        # perfectly good pin and then fail deriving a replacement.
        if [ -n "$local_digest" ] && [ "$have" != "$local_digest" ]; then
          echo "note: $ENVFILE pins ${have##*@}"
          echo "      but ${IMAGE}:${TAG} is now ${local_digest##*@} — regenerating."
          echo "      (the env file is what deploys; a rebuild alone never reaches the CVM)"
          rm -f "$ENVFILE"
        fi
        ;;
      *) echo "note: $ENVFILE names ${have:-<nothing>}, not ${IMAGE}@… — regenerating"
         rm -f "$ENVFILE" ;;
    esac
  fi
  # Before the env file is consulted OR regenerated: a stale local image would
  # otherwise be laundered into a fresh-looking pin by the digest check above.
  ds_assert_image_matches_source
  # DS_DERIVE_IMAGE tells cmd_envfile that THIS regeneration must come from the
  # local image, not from an exported PROBE_IMAGE — see its comment for the
  # silent loop that closes.
  [ -f "$ENVFILE" ] || DS_DERIVE_IMAGE=1 cmd_envfile
  ds_check_pullable "$(grep '^PROBE_IMAGE=' "$ENVFILE" | head -1 | cut -d= -f2-)"
  # The engine too, and on the GPU run this is the one that matters most: the
  # CVM pulls BOTH images, so an unpullable engine wastes the same boot as an
  # unpullable probe — at $4.80/hr rather than $0.058.
  # `|| true` IS LOAD-BEARING, and leaving it off cost a deploy. ENGINE_IMAGE is
  # absent from the env file on every CPU run, and `set -o pipefail` (line 86)
  # makes a pipeline report the LAST NON-ZERO status — so grep's 1 survives
  # `head` and `cut` and becomes the assignment's status, which errexit turns
  # into an abort. Measured 2026-09-01: `recreate` printed `anonymous pull OK`
  # and stopped there, never reaching `phala deploy`, with no error and no CVM.
  # Exactly the shape ds_pick's comment documents.
  #
  # THE RULE IS POSITION, NOT LIKELIHOOD — which matters because the sibling
  # PROBE_IMAGE line above needs no `|| true` and it is easy to conclude the
  # wrong thing about why. A command substitution in ARGUMENT position cannot
  # trip errexit: only the outer command's status counts, so a missed grep
  # there merely passes an empty argument. In ASSIGNMENT position the
  # substitution's status IS the statement's, and errexit acts on it. So the
  # protection is where the `$( )` sits, not whether the key happens to be
  # present — an argument-position call is safe even for a key that is usually
  # absent, and an assignment needs the guard even for one that is usually
  # there.
  #
  # `if`, not `[ … ] && …`, for the same family of reason: a trailing test that
  # evaluates false would make the FUNCTION return non-zero.
  local engine
  engine="$(grep '^ENGINE_IMAGE=' "$ENVFILE" 2>/dev/null | head -1 | cut -d= -f2- || true)"
  if [ -n "$engine" ]; then
    ds_check_pullable "$engine"
  fi
  # `phala deploy`, NOT `phala cvms create` — the latter does not exist in the
  # v1.1.21 CLI (`phala cvms` has no create verb at all; `cvms upgrade` is
  # deprecated in favour of deploy). Likewise `-e <file>` rather than
  # --env-file, which is deprecated, and --instance-type rather than
  # --node-type, which was never a flag.
  # --no-dev-os, or the CLI silently backdoors the CVM. Absent it, `phala deploy`
  # searches ~/.ssh/{id_rsa,id_ed25519,id_ecdsa,id_dsa}.pub, takes the first hit,
  # and appends it as DSTACK_AUTHORIZED_KEYS — which Phala's pre-launch script
  # writes to root's authorized_keys in the guest. It prints nothing. The 2026-08
  # capture in testdata/ds_info.json carries that name in allowed_envs from a run
  # of THIS script, which is how it was found, and is why the flag is here rather
  # than only in the operator recipe: the probe is what a reader copies.
  # No --listed, deliberately, and this is the one place the probe DIVERGES from
  # the operator recipe. A probe CVM is torn down within the hour; publishing it
  # to Phala's trust center would put a throwaway beside the real deployments.
  # Operators want the opposite (deploy/dstack/README.md), and it is force-new,
  # so a real node has to carry it from its first deploy.
  local args=(
    --name "$CVM"
    --compose "$COMPOSE"
    --env "$ENVFILE"
    --instance-type "$INSTANCE_TYPE"
    --image "$OS_IMAGE"
    --wait
  )
  # NO_DEV_OS=0 deploys DIRTY on purpose, and check 14 needs it: a detector
  # exercised only against clean deployments is indistinguishable from one that
  # never fires. Loud, because the difference between the two runs is a root
  # login and nothing else in the output says so.
  if [ "${NO_DEV_OS:-1}" = "0" ]; then
    echo "WARNING: deploying WITHOUT --no-dev-os. The CLI will ship a key from" >&2
    echo "         ~/.ssh/*.pub as DSTACK_AUTHORIZED_KEYS and Phala will install" >&2
    echo "         it as root inside the CVM. This is the check-14 fixture — do" >&2
    echo "         not leave such a CVM serving." >&2
  else
    args+=(--no-dev-os)
  fi
  [ -n "$TEEPOD_ID" ] && args+=(--node-id "$TEEPOD_ID")
  phala deploy "${args[@]}"
  echo
  echo "now: $0 logs   # wait for 'serving for ${SERVE_FOR}'"
}

# Confirms the exact digest is pullable ANONYMOUSLY, which is what the CVM does.
#
# This is the check that would have turned an `unauthorized` 78 seconds into a
# paid CVM boot into a one-second local failure. It deliberately uses curl and
# not `docker manifest inspect`: the local daemon has your credentials cached,
# so docker can pull a private package the CVM cannot, and would report success
# for the exact case we care about. A fresh GHCR package is PRIVATE by default,
# so this fires on the common path, not an exotic one.
ds_check_pullable() {
  local ref="$1" repo tok code
  case "$ref" in
    ghcr.io/*) repo="${ref#ghcr.io/}"; repo="${repo%%@*}" ;;
    *) echo "note: anonymous-pull check only implemented for ghcr.io; skipping for $ref"
       return 0 ;;
  esac
  local digest="${ref#*@}"
  # The token endpoint's OWN status is the private-package signal: GHCR answers
  # 401 there and never lets you reach the manifest at all. Reading only the
  # body and treating "no token" as "skip the check" silently passed the single
  # most likely failure — a fresh GHCR package is private by default. Verified
  # 2026-08-26: ghcr.io/txnlab/csprobe returns 401 UNAUTHORIZED from /token,
  # ghcr.io/pbennett/dstackprobe returns 200 with a token.
  local tmp tcode; tmp="$(mktemp)"
  tcode="$(curl -sS -o "$tmp" -w '%{http_code}' --max-time 10 \
        "https://ghcr.io/token?scope=repository:${repo}:pull" 2>/dev/null || echo 000)"
  tok="$(sed -n 's/.*"token":"\([^"]*\)".*/\1/p' "$tmp")"
  rm -f "$tmp"
  case "$tcode" in
    401|403)
      die "the CVM cannot pull this image — ghcr.io/${repo} is PRIVATE or does not exist
  (HTTP $tcode from GHCR's anonymous token endpoint, so the pull never even starts).
  A new GHCR package is private by default. Either:
    * make it public:  https://github.com/users/<you>/packages/container/${repo##*/}/settings
    * or pass DOCKER_AUTH_CONFIG through the compose env (more moving parts)
  Note your local docker CAN pull it — it has your credentials cached. The CVM cannot." ;;
  esac
  [ -n "$tok" ] || { echo "note: no anonymous GHCR token (HTTP $tcode); skipping the pull check"; return 0; }
  code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 \
        -H "Authorization: Bearer ${tok}" \
        -H 'Accept: application/vnd.oci.image.index.v1+json' \
        -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
        -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json' \
        -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
        "https://ghcr.io/v2/${repo}/manifests/${digest}")" || true
  case "$code" in
    200) echo "anonymous pull OK: ${repo}@${digest:0:19}…" ;;
    401|403)
      die "the CVM cannot pull this image — ghcr.io/${repo} is PRIVATE (HTTP $code).
  A new GHCR package is private by default. Either:
    * make it public:  https://github.com/users/<you>/packages/container/${repo##*/}/settings
    * or pass DOCKER_AUTH_CONFIG through the compose env (more moving parts)
  Fixing this now costs a second; discovering it costs a CVM boot." ;;
    404)
      die "ghcr.io/${repo}@${digest:0:19}… does NOT exist (HTTP 404).
  The digest is stale or belongs to another registry account. Re-push and re-derive:
    unset PROBE_IMAGE && $0 build && $0 push" ;;
    *) echo "note: anonymous manifest fetch returned HTTP $code — proceeding, but if the"
       echo "      CVM logs 'unauthorized' at boot, this was why." ;;
  esac
}

# Lists the physical HOST MACHINES your CVM can land on.
#
# NAMING, because it is a three-way collision in this repo and it WILL confuse
# someone: Phala's CLI calls these "nodes" (`phala nodes list`), Phala's API
# errors call them "teepods" ("No teepod found matching all requirements"), and
# in THIS repo a "node" is a zs-node — the thing an operator registers on chain
# with createNode and a node_id. They are unrelated. This subcommand is named
# `teepods` after Phala's own error text, with a `hosts` alias, precisely so the
# word "node" never means two things inside this tree. The workspace AGENTS.md
# already carries an operator-vs-node rule; do not make it a third.
#
# Phala's dashboard does not meaningfully surface these — the CLI is where they
# are visible, and both commands below are marked [UNSTABLE] upstream.
#
# Why it matters: capacity is per-host, so a provision failure usually means
# "not on the host the scheduler picked", not "nowhere". Pin one with TEEPOD_ID=.
# This is the equivalent of csprobe.sh's gpu-sweep on the GCP side.
cmd_teepods() {
  need phala
  phala nodes list
  echo
  echo "--- images each host carries ---"
  phala cvms list-nodes 2>/dev/null | grep -E 'ID:|Name:|Region:|dstack-' || true
  echo
  echo "GPU needs a dstack-nvidia-* image AND a host with free GPU capacity."
  echo "Retry pinned:  CVM=$CVM TEEPOD_ID=<id> INSTANCE_TYPE=h200.small \\"
  echo "               OS_IMAGE=dstack-nvidia-0.5.12 EXPECT_GPU=1 $0 recreate"
}

cmd_delete() {
  need phala
  local id; id="$(ds_cvm_app_id)"
  phala cvms delete "${id:-$CVM}" --yes 2>/dev/null || true
}

# DESTROYS THE IDENTITY. delete-then-create makes a new app, hence a new app_id
# and a new public hostname (the gateway publishes
# https://<app-id>-<port>.<domain>). Measured 2026-08-25: two deployments of a
# byte-identical compose kept the same compose_hash — the measurement is
# deterministic — but got different app_ids.
#
# That measurement was real but it answers the wrong question, and it is worth
# saying so plainly because the earlier draft of this file left the wrong
# impression: it measured the DESTROY path, which is not how software is
# updated here. Shipping a new container is an IN-PLACE update — `$0 update`,
# below — which keeps app_id and the hostname and moves only compose_hash. Use
# `recreate` only to change something that cannot be updated in place (region,
# name, host pin, KMS, filesystem), and expect to re-register baseUrl when you do.
cmd_recreate() { cmd_delete; cmd_create; }

# The path a real deployment uses to ship a new build: same app, new compose.
# `phala deploy --cvm-id` — NOT `phala cvms upgrade`, which is deprecated and
# whose help text points here. Deliberately passes no --name/--instance-type/
# --image: --name is force-new upstream, and the rest are separate concerns we
# do not want silently riding along with a software update.
#
# No --no-dev-os here either, unlike cmd_create. Reading the v1.1.21 CLI, only
# the PROVISION path appends DSTACK_AUTHORIZED_KEYS; the update path builds
# allowed_envs from the env-file keys alone. That is an asymmetry check 15
# MEASURES rather than something this script should assume — if an update turns
# out to re-add the key, the flag belongs here and check 15 is what says so.
#
# ADOPTS THE CURRENT LOCAL DIGEST, because "ship a new build" is the entire
# point of this verb and the env file is what actually deploys. Without it a
# build + push + update reported success three times over while re-deploying
# the previous binary — the stale-digest trap cmd_create documents, which bites
# harder here since there is no repo change to notice.
#
# HOLD_IMAGE=1 opts out, for the callers whose experiment REQUIRES the image
# held fixed while something else changes: cmd_env_stability (check 15 varies
# only the env — swapping the binary underneath would measure two things at
# once) and cmd_stability, which sets PROBE_IMAGE explicitly for the opposite
# reason.
cmd_update() {
  need phala
  [ -f "$ENVFILE" ] || die "no $ENVFILE — run: $0 envfile (with PROBE_IMAGE set)"
  if [ "${HOLD_IMAGE:-0}" != "1" ]; then
    local have local_digest
    # `|| true` — see ds_pick; the comparison below already treats an empty
    # `have` as "adopt the freshly pushed digest", which errexit would preempt.
    have="$(grep '^PROBE_IMAGE=' "$ENVFILE" | head -1 | cut -d= -f2- || true)"
    local_digest="$(ds_repo_digest)"
    if [ -n "$local_digest" ] && [ "$have" != "$local_digest" ]; then
      echo "note: adopting the freshly pushed ${local_digest##*@}"
      echo "      (was ${have##*@})"
      PROBE_IMAGE="$local_digest" KEEP_CANARY=1 cmd_envfile
    fi
  fi
  ds_check_pullable "$(grep '^PROBE_IMAGE=' "$ENVFILE" | head -1 | cut -d= -f2-)"
  phala deploy --cvm-id "$CVM" --compose "$COMPOSE" --env "$ENVFILE" --wait
}

# --- check 13: is the public URL stable across a software update? -----------
#
# Phala's own contract, from the Terraform provider's force-new list (the
# clearest statement of it in their docs): docker_compose, image, env, size,
# disk_size and replicas are IN-PLACE updatable, while name, region, node_id,
# kms, custom_app_id, nonce, listed, ssh_authorized_keys and storage_fs are
# force-new. So the answer should be yes. This runs it rather than believing it.
#
# The experiment is one variable: rebuild the image with a fresh BUILD_ID so its
# digest changes, push, deploy in place, and compare four things. Everything
# else — canary, serve window, OS image, instance type — is held constant.
#
# What each comparison is for, because three of the four could pass vacuously:
#   app_id      MUST NOT move  — this is the hostname, and the on-chain baseUrl
#   app URL     MUST NOT move  — the derived fact operators actually care about
#   compose_hash MUST move     — else the control plane accepted nothing and the
#                                two "unchanged" results above are meaningless
#   build_id    MUST move      — reported from INSIDE by the running container,
#                                so it is the only one that proves the new image
#                                is actually executing. compose_hash moving only
#                                proves the record was written.
#   instance_id  reported, not asserted — whether the VM itself is recreated is
#                                a real finding either way (it bears on whether
#                                KMS-derived keys and volumes survive), and
#                                asserting a direction here would be guessing.
cmd_stability() {
  need phala; need docker; need jq
  local dir="testdata/ds_stability"
  mkdir -p "$dir"

  echo "=== BEFORE ==="
  ds_snapshot > "$dir/before.txt" || die "could not read $CVM — is it running? ($0 list)"
  cat "$dir/before.txt"

  local new_id
  new_id="stability-$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  echo
  echo "=== rebuilding with BUILD_ID=$new_id (stands in for a new commit) ==="
  BUILD_ID="$new_id" cmd_build >/dev/null
  cmd_push | tail -3
  local digest
  digest="$(ds_repo_digest)"
  [ -n "$digest" ] || die "no ${IMAGE}@sha256:… digest after push — cannot update"
  PROBE_IMAGE="$digest" KEEP_CANARY=1 cmd_envfile

  echo
  echo "=== in-place update ==="
  cmd_update

  # `--wait` returns when the DEPLOYMENT is complete, which is earlier than the
  # new container having reached TestDS_Info. Snapshotting immediately would
  # read the previous run's DS_IDENTITY line off the retained log and report
  # "the old container may still be serving" — a false FAIL on the one row that
  # carries the real evidence. Poll for the expected id instead.
  echo
  ds_await_build "$new_id"

  echo
  echo "=== AFTER ==="
  ds_snapshot > "$dir/after.txt"
  cat "$dir/after.txt"

  echo
  ds_verdict "$dir/before.txt" "$dir/after.txt" "$new_id"
}

# Waits for the NEW image to announce itself from inside the CVM. Bounded, and
# on timeout it says the wait expired rather than falling through silently —
# "we did not wait long enough" and "the update did not take" produce the same
# snapshot, and only this message distinguishes them.
ds_await_build() {
  local want="$1" waited=0 max="${STABILITY_WAIT:-500}"
  echo "waiting for build_id=$want to appear in the CVM's own log (max ${max}s)…"
  while [ "$waited" -lt "$max" ]; do
    if cmd_logs 2>/dev/null | grep -aq "DS_IDENTITY build_id=$want"; then
      echo "  seen after ${waited}s"
      return 0
    fi
    sleep 10
    waited=$((waited + 10))
  done
  echo "  NOT seen after ${max}s. The snapshot below will show the OLD build_id, and"
  echo "  that is ambiguous: either the new container has not started yet (raise"
  echo "  STABILITY_WAIT and re-run '$0 stability'), or the update did not take."
  echo "  Check '$0 logs' and '$0 serial' before recording a FAIL."
  return 0
}

# One record per line, fixed keys, so the verdict can diff it without parsing
# phala's JSON shape twice. Recursive descent rather than a fixed path on
# purpose: the CLI nests the CVM object differently across --json commands and
# api-versions, and a fixed path would silently yield null on a shape change —
# which would read as "field absent" rather than "this script is out of date".
ds_snapshot() {
  local j
  j="$(phala cvms get "$CVM" --json 2>/dev/null)" || return 1
  [ -n "$j" ] || return 1
  printf 'app_id=%s\n'       "$(ds_field "$j" app_id)"
  # Both, because neither is reliably present. Measured 2026-08-26: `phala cvms
  # get --json` returns NO instance_id at all (and an empty endpoints[].instance)
  # while vm_uuid is populated — so keying the VM-identity row on instance_id
  # alone compared "" against "" and reported "the VM was reused" from a field
  # that was never there. vm_uuid is the one that answers it today; instance_id
  # stays because /Info inside the guest does publish it and another api-version
  # may too.
  printf 'instance_id=%s\n'  "$(ds_field "$j" instance_id)"
  printf 'vm_uuid=%s\n'      "$(ds_field "$j" vm_uuid)"
  printf 'compose_hash=%s\n' "$(ds_field "$j" compose_hash)"
  printf 'status=%s\n'       "$(ds_field "$j" status)"
  # Scoped to URLs that carry the app_id, i.e. the gateway hostnames this check
  # is about. A blanket sweep of every https:// string also picks up kms_info.url
  # and syslog_endpoint, and one of those moving for an unrelated reason would
  # read as "the hostname changed" — a false FAIL on the headline result.
  # urls_all is kept alongside it as a report-only field so a shape change is
  # visible rather than silently narrowing what gets compared.
  local app; app="$(ds_field "$j" app_id)"
  printf 'urls_app=%s\n' "$(printf '%s' "$j" | jq -r --arg a "$app" \
      '[.. | strings | select(startswith("https://") and ($a != "") and (contains($a)))]
       | unique | join(",")')"
  printf 'urls_all=%s\n' "$(printf '%s' "$j" | jq -r \
      '[.. | strings | select(startswith("https://"))] | unique | join(",")')"
  # ONE log fetch for all four in-guest rows, and that is a correctness
  # requirement rather than a saved round trip. Fetching per row lets the new
  # container's line land BETWEEN two fetches, so `surface` is the old boot's
  # while `surface_run` is the new one's — a stale reading wearing a fresh
  # boot id, which is precisely the state run= was added to detect. The
  # verdict then reads guest and control plane as genuinely disagreeing and
  # prints its loudest possible finding against the platform.
  local logs; logs="$(cmd_logs 2>/dev/null || true)"
  # From INSIDE the CVM. The guest agent is the authority on what is running;
  # the control plane only knows what it was asked to run.
  printf 'build_id=%s\n' "$(ds_pick "$logs" 'DS_IDENTITY build_id=[^ ]*' | cut -d= -f2)"
  # Check 15's row: the whole measured content surface as TestDS_MeasurementSurface
  # saw it from inside. Kept as one opaque string because the question is only
  # ever "did any of it move", and naming the sub-fields here would mean two
  # places to update when the Go side adds one.
  #
  # run= is stripped OUT of that string and captured separately: it changes on
  # every boot by construction, so leaving it in would make the surface differ
  # from itself and turn the opaque comparison into a constant "moved".
  local surface; surface="$(ds_pick "$logs" 'DS_SURFACE .*')"
  printf 'surface=%s\n' "$(printf '%s' "$surface" | sed 's/ run=[^ ]*//')"
  # WHICH BOOT the surface above came from. `phala logs` is a bounded tail, so
  # a snapshot can silently read the PREVIOUS container's line; comparing this
  # against the pre-update value is the only way to tell "nothing moved" from
  # "nothing was re-read".
  printf 'surface_run=%s\n' "$(printf '%s' "$surface" | ds_field_of run)"
  printf 'allowed_envs=%s\n' "$(printf '%s' "$surface" | ds_field_of allowed_envs)"
}

# Last match of a pattern in a captured blob, or empty.
#
# EVERY extraction here goes through this, because `set -euo pipefail` turns a
# non-matching grep into a script abort: `local x; x="$(… | grep …)"` is two
# statements, so the assignment's exit status is the pipeline's and errexit
# kills the run. That is not theoretical — it is the exact shape that made the
# "no in-guest reading" branch below unreachable while ending the run on two
# green PASS lines with no summary and no cleanup.
ds_pick() { printf '%s' "$1" | grep -ao "$2" | tail -1 || true; }

# One `k=v` field off a DS_SURFACE line on stdin.
ds_field_of() { grep -ao "$1=[^ ]*" | tail -1 | cut -d= -f2- || true; }

ds_field() {
  printf '%s' "$1" | jq -r --arg k "$2" \
    '[.. | objects | select(has($k)) | .[$k] | select(. != null)] | first // ""'
}

ds_verdict() {
  local before="$1" after="$2" want_build="$3" fails=0
  # `|| true` because a MISSING key is a case this function reports on rather
  # than dies over — every caller below tests for an empty value and prints
  # INCONCLUSIVE. Without it, `set -o pipefail` carries grep's exit 1 out
  # through head/cut, `set -e` sees a failing command substitution in an
  # assignment, and the whole verdict aborts silently at the first absent
  # field — turning "one key is missing" into "check 13 printed nothing".
  get() { grep "^$2=" "$1" | head -1 | cut -d= -f2- || true; }

  local a_before a_after u_before u_after c_before c_after b_before b_after i_before i_after
  a_before="$(get "$before" app_id)";       a_after="$(get "$after" app_id)"
  u_before="$(get "$before" urls_app)";     u_after="$(get "$after" urls_app)"
  c_before="$(get "$before" compose_hash)"; c_after="$(get "$after" compose_hash)"
  b_before="$(get "$before" build_id)";     b_after="$(get "$after" build_id)"
  i_before="$(get "$before" instance_id)";  i_after="$(get "$after" instance_id)"

  echo "--- CHECK 13: URL stability across an in-place software update ---"

  if [ -z "$a_before" ] || [ -z "$a_after" ]; then
    echo "INCONCLUSIVE app_id: empty on one side — nothing below is meaningful."
    return 1
  fi
  if [ "$a_before" = "$a_after" ]; then
    echo "PASS  app_id UNCHANGED      $a_before"
  else
    echo "FAIL  app_id CHANGED        $a_before -> $a_after"; fails=$((fails+1))
  fi

  if [ -z "$u_before" ] && [ -z "$u_after" ]; then
    # Not a pass. Two empty strings compare equal, which is exactly the shape
    # of a vacuous result — and it happens for a mundane reason (the CLI stopped
    # returning public_urls, or the app_id filter matched nothing).
    echo "INCONCLUSIVE public URLs: none found on either side. Check 'urls_all' in"
    echo "      the snapshots — the app-scoped filter may need updating."
    fails=$((fails+1))
  elif [ "$u_before" = "$u_after" ]; then
    echo "PASS  public URLs UNCHANGED $u_before"
  else
    echo "FAIL  public URLs CHANGED   $u_before -> $u_after"; fails=$((fails+1))
  fi

  # A "no change" here would mean the update was a no-op, which would make the
  # two PASSes above vacuous — an unchanged app cannot change its hostname.
  if [ -n "$c_before" ] && [ "$c_before" != "$c_after" ]; then
    echo "PASS  compose_hash MOVED    ${c_before:0:16}… -> ${c_after:0:16}…"
  else
    echo "FAIL  compose_hash did NOT move (${c_before:0:16}…) — the update was a"
    echo "      no-op, so the stability results above prove nothing."; fails=$((fails+1))
  fi

  # The only line reported from inside the guest. "unset" on both sides is the
  # vacuous pass this exists to catch: an image built without the ARG.
  if [ "$b_after" = "$want_build" ] && [ "$b_before" != "$b_after" ]; then
    echo "PASS  build_id MOVED        $b_before -> $b_after (new container is running)"
  elif [ "$b_before" = "unset" ] && [ "$b_after" = "unset" ]; then
    echo "FAIL  build_id is 'unset' on BOTH sides — the image was built without"
    echo "      --build-arg ZS_DS_BUILD_ID, so this proves nothing. Rebuild."; fails=$((fails+1))
  else
    echo "FAIL  build_id $b_before -> $b_after (wanted $want_build) — the control"
    echo "      plane took the update but the old container may still be serving."; fails=$((fails+1))
  fi

  # Prefer whichever VM-identity field the control plane actually populated. An
  # absent field must NOT be read as "unchanged": "" = "" compares equal and
  # would assert the VM was reused on no evidence at all.
  local vlabel="vm_uuid" v_before v_after
  v_before="$(get "$before" vm_uuid)"; v_after="$(get "$after" vm_uuid)"
  if [ -z "$v_before$v_after" ]; then
    vlabel="instance_id"; v_before="$i_before"; v_after="$i_after"
  fi
  if [ -z "$v_before" ] && [ -z "$v_after" ]; then
    echo "NOTE  VM identity UNKNOWN — neither vm_uuid nor instance_id is present in"
    echo "      'phala cvms get --json', so whether the VM was reused or replaced is"
    echo "      NOT answered. Do not record it either way."
  elif [ "$v_before" = "$v_after" ]; then
    echo "NOTE  $vlabel UNCHANGED $v_before — the VM was reused, so volumes"
    echo "      and KMS-derived keys were never re-derived by this update."
  else
    echo "NOTE  $vlabel CHANGED   $v_before -> $v_after — the VM was replaced"
    echo "      under a stable app_id. Anything keyed to it is NOT durable."
  fi

  echo
  if [ "$fails" -eq 0 ]; then
    echo "VERDICT: the public hostname is STABLE across a software update. An"
    echo "operator ships a new build with 'phala deploy --cvm-id' and the on-chain"
    echo "baseUrl keeps pointing at it. Note what this costs: the hostname is NOT a"
    echo "function of the measurement, so a payer learns nothing about the running"
    echo "code from the URL and MUST fetch a live quote per session."
  else
    echo "VERDICT: $fails check(s) FAILED — do not record this as stable."
  fi
  return 0
}

# Scoped to $CVM via --cvm-id deliberately. On the GCP side an unscoped log read
# returned a PREVIOUS run's findings and cost a debugging cycle (2026-08-24);
# the same mistake is available here. Note `phala cvms logs` is DEPRECATED — the
# live command is top-level `phala logs`.
# `phala logs` takes an OPTIONAL container name, and omitting it stopped being
# safe the moment the compose grew a second service: with one container the
# choice was unambiguous, with two the CLI picks for you. Measured 2026-08-31 —
# a bare `logs` returned dsengine's output, so `summary` reported the engine's
# expected failures (no dstack socket, :9090 already bound) as if they were the
# probe's, and check 16's own lines were nowhere because they are in the other
# log entirely.
#
# The project name inside the CVM is `dstack`, so the names are
# dstack-<service>-1. Overridable because that prefix is dstack's convention
# rather than anything this repo controls.
DS_LOG_CONTAINER="${DS_LOG_CONTAINER:-dstack-dstackprobe-1}"
DS_ENGINE_CONTAINER="${DS_ENGINE_CONTAINER:-dstack-dsengine-1}"
DS_GPUCC_CONTAINER="${DS_GPUCC_CONTAINER:-dstack-dsgpucc-1}"

cmd_logs() {
  need phala
  if [ "${1:-}" = "-f" ]; then
    phala logs --cvm-id "$CVM" --follow "$DS_LOG_CONTAINER"
  else
    phala logs --cvm-id "$CVM" --tail 2000 "$DS_LOG_CONTAINER"
  fi
}

# Check 16's other half. The engine container's whole expected output is two
# lines, so this is short by design — and a FULL TEST SUITE here is the tell
# that the deployed image predates the sidecar branch in TestMain.
cmd_enginelogs() {
  need phala
  if [ "${1:-}" = "-f" ]; then
    phala logs --cvm-id "$CVM" --follow "$DS_ENGINE_CONTAINER"
  else
    phala logs --cvm-id "$CVM" --tail 200 "$DS_ENGINE_CONTAINER"
  fi
}

# GPU CC mode. This exists only on a GPU run (dstackprobe.gpu.compose.yaml), and
# it is the one place on the CVM where nvidia-smi can answer — see that file's
# dsgpucc comment for why the probe's own call cannot.
cmd_gpucclogs() { need phala; phala logs --cvm-id "$CVM" --tail 200 "$DS_GPUCC_CONTAINER"; }

# The serial console: boot, kernel, and docker-compose output. This is the one
# that works when the CONTAINER NEVER STARTS — a bad image reference, an
# unpullable private package, a compose the agent rejected. On the GCP side that
# was exactly when the container log was empty and the serial console had the
# reason, so reach for this first on any run that produces no findings.
cmd_serial() { need phala; phala logs --cvm-id "$CVM" --serial --tail 200; }

cmd_list() { need phala; phala cvms list; }

# An INDEPENDENT read of the attestation, from Phala's control plane rather than
# from inside the CVM. Worth capturing alongside the probe's own /GetQuote
# output: agreement between the two is a cross-check that the guest agent is not
# reporting something only the workload sees, and any field present here but
# absent there is a field a payer could read that the node cannot.
cmd_attest() { need phala; phala cvms attestation "$CVM" --json; }

# Check 12's other half: the URL SHAPE matters as much as reachability. If
# Phala's gateway terminates TLS, the operator story is tls.mode: off with no
# ACME and no ip_sync — and that URL is what goes in baseUrl at createNode.
#
# Prints the WHOLE record rather than grepping one line out, because the shape
# is the finding. An earlier version took the first URL it matched and handed it
# to curl, which returned the gateway's HTML landing page — a dashboard URL is
# not the app ingress, and "got a 200" read as success when nothing had reached
# the probe.
# The gateway hostname, READ from the control plane rather than assembled.
#
# This used to print `phala cvms get` and tell you to build
# https://<app-id>-<port>.<gateway-domain> by hand from what you saw. That is
# three things to get right (which id, which of several domains in the payload,
# which port suffix) for a URL the CLI already computes: `cvms get --json`
# carries `.endpoints[].app` fully formed. Every hand-assembled attempt in this
# spike was wrong, which is the whole argument for reading it.
ds_app_endpoints() {
  phala cvms get "$CVM" --json 2>/dev/null | jq -r '.endpoints[]?.app // empty'
}

cmd_url() {
  need phala; need jq
  local j; j="$(phala cvms get "$CVM" --json 2>/dev/null || true)"
  [ -n "$j" ] || die "no JSON from 'phala cvms get $CVM' — is the CVM up? try: $0 list"

  local app base
  app="$(printf '%s' "$j" | jq -r '.app_id // empty')"
  base="$(printf '%s' "$j" | jq -r '.gateway.base_domain // empty')"

  echo "app_id      = ${app:-<none>}"
  echo "base_domain = ${base:-<none>}"
  echo
  echo "published endpoints (curl these):"
  ds_app_endpoints | sed 's/^/  /'
  echo
  # The control-plane half of check 16, and the stronger half: an engine port
  # that never appears here is unpublished by the platform's own account of the
  # deployment, which no curl can establish as cleanly. dsengine declares no
  # `ports:` — docker compose forbids it alongside `network_mode: service:` —
  # so exactly one endpoint is the expected result.
  local n; n="$(ds_app_endpoints | grep -c . || true)"
  if [ "${n:-0}" = "1" ]; then
    echo "CHECK 16 (outside, control plane): exactly one published endpoint — the"
    echo "engine port is not exposed at the gateway."
  else
    echo "CHECK 16 (outside, control plane): ${n} endpoints. Expected 1. If one of"
    echo "them carries 11435 the engine is REACHABLE from outside and the sidecar"
    echo "shape is not what this deployment is testing."
  fi
  echo
  echo "next: $0 outside    # curls both, and asserts the engine is unreachable"
}

# Both outside-the-CVM assertions, so neither has to be assembled by hand.
#
# The negative one needs its verdict stated carefully. dstack's gateway is a
# WILDCARD (`_.<base_domain>`), so the engine hostname RESOLVES and TLS
# completes — what comes back is the gateway's own error for a port it cannot
# map, not a connection refusal. So the assertion is on the BODY: whatever the
# status, it must not be the engine. A status-only check would read a gateway
# 502 as the finding and a gateway 200 error page as a pass.
cmd_outside() {
  need phala; need jq; need curl
  local j; j="$(phala cvms get "$CVM" --json 2>/dev/null || true)"
  [ -n "$j" ] || die "no JSON from 'phala cvms get $CVM' — is the CVM up?"
  local app base app_url
  app="$(printf '%s' "$j" | jq -r '.app_id // empty')"
  base="$(printf '%s' "$j" | jq -r '.gateway.base_domain // empty')"
  [ -n "$app" ] && [ -n "$base" ] || die "no app_id / gateway.base_domain in the payload"

  # BUILT, not read off .endpoints[0]. Measured 2026-09-01 on the GPU CVM: the
  # control plane listed a port-8000 endpoint first — the platform's own
  # default, nothing to do with this compose — so check 12 curled a port
  # nothing listens on and reported UNCONFIRMED against a probe that was
  # answering perfectly on 9090. A false negative on a reachability check is
  # the worst shape available here, because the reader's next move is to go
  # hunting for a serve window that never closed.
  #
  # Building both URLs the same way, differing only in the port, is also what
  # makes the check-12 / check-16 contrast mean anything: same gateway, same
  # host shape, one port answers and the other does not.
  app_url="https://${app}-${PROBE_PORT}.${base}"

  echo "GET $app_url"
  local body=""
  body="$(curl -sS --max-time 10 "$app_url" 2>&1 || true)"
  printf '%s\n' "$body" | head -3
  case "$body" in
    *"ds-probe alive"*) echo "  CHECK 12 CONFIRMED — the probe is reachable, and note whether it was https"
                        echo "  (i.e. the gateway terminated TLS for you)." ;;
    *)                  echo "  NOT the probe. Check 12 UNCONFIRMED — is the serve window still open?" ;;
  esac

  # Same hostname shape, engine port. Assembled from app_id + base_domain
  # rather than edited out of app_url: the published host ends
  # …-9090.dstack-pha-prodN.phala.network, so a `${app_url%-*}` trim cuts at the
  # LAST hyphen — the one inside `dstack-pha-prod5` — and produces a hostname
  # that fails for the wrong reason. This is also the one URL that must be
  # built, since the whole point is that the control plane does not offer it.
  local engine_url="https://${app}-${ENGINE_PORT}.${base}"
  echo
  echo "GET $engine_url   (must NOT answer)"
  # ONE request, body and status together. Two calls also double-counted the
  # failure fallback (curl's own `000` plus an `|| echo 000`, printing 000000)
  # and asked the gateway twice for an answer that is interesting precisely
  # because there isn't one. With 2>&1 a transport failure puts curl's message
  # on the body side and still emits the -w code, so both branches parse alike.
  local resp="" ebody="" ecode=""
  resp="$(curl -sS --max-time 10 -w '\n%{http_code}' "$engine_url" 2>&1 || true)"
  ecode="${resp##*$'\n'}"
  ebody="${resp%$'\n'*}"
  printf '%s\n' "$ebody" | head -3
  # THE DISCRIMINATOR IS THE STATUS, NOT THE BODY TOKEN — and getting that
  # backwards made this check vacuous on exactly the runs it matters most on.
  # `ds-sidecar alive` is emitted only by the stand-in; an engine run deploys
  # real Kronk, which never says it, so a body-token rule reported CONFIRMED
  # for every possible outcome including the gateway genuinely reaching the
  # engine. A check that cannot fail is not a check.
  #
  # Measured 2026-09-01 on the GPU CVM: an unrouted port answers with curl 52
  # (`Empty reply from server`) and `http_code` 000 — verified against port
  # 8000 as a control, with 9090 returning 200 on the same gateway in the same
  # minute. So 000 is this gateway's "no route", and ANY status at all means
  # something answered on that port, which is the finding regardless of what it
  # said. The body is still printed and still inspected, but only to sharpen
  # the report; it no longer decides it.
  case "$ecode" in
    000)
      echo "  CHECK 16 CONFIRMED (http 000, no reply) — the gateway has no route to"
      echo "  ${ENGINE_PORT}. Unreachable from outside by construction: no published port,"
      echo "  and bound to loopback. (Control: an unpublished port answers identically,"
      echo "  and ${PROBE_PORT} answers 200 on this same gateway.)" ;;
    *)
      echo "  CHECK 16 FAILED (http ${ecode}) — SOMETHING answered on ${ENGINE_PORT} from"
      echo "  OUTSIDE the CVM. The engine is bound to 127.0.0.1 and declares no ports,"
      echo "  so any status here means the gateway reaches into the shared namespace."
      case "$ebody" in
        *"ds-sidecar alive"*) echo "  The body is the stand-in's token: it is definitively the sidecar." ;;
        *"<html"*|*"<!DOCTYPE"*|*"<!doctype"*)
          echo "  The body is HTML, so this may be a gateway error page rather than the"
          echo "  engine — re-check by hand before concluding the shape is broken." ;;
        *) echo "  Read the body above: if it is an OpenAI-shaped reply, it is the engine." ;;
      esac
      echo "  The sidecar shape would then need an explicit bind address rule, not just"
      echo "  the absence of a port." ;;
  esac
}

# Takes the URL explicitly. Guessing it is what produced the HTML.
cmd_curl() {
  local url="${1:-}"
  [ -n "$url" ] || die "usage: $0 curl <url>   (run '$0 url' to find the :9090 host)"
  echo "GET $url"
  local body
  body="$(curl -sS --max-time 10 "$url")" || die "unreachable"
  printf '%s\n' "$body"
  echo
  case "$body" in
    *"ds-probe alive"*)
      echo "CHECK 12 CONFIRMED — that is the probe. Record this URL's shape, and"
      echo "whether it was https (i.e. the gateway terminated TLS for you)." ;;
    *"<html"*|*"<!DOCTYPE"*|*"<!doctype"*)
      echo "NOT the probe — this is HTML, so you reached Phala's gateway and not"
      echo "the container. Check 12 is UNCONFIRMED. Try the <app-id>-9090 host." ;;
    *)
      echo "NOT the probe — expected a line starting 'ds-probe alive'."
      echo "Check 12 is UNCONFIRMED." ;;
  esac
}

# --- check 14 (host half): is the operator's ssh key actually usable? -------
#
# The in-CVM half (TestDS_NoOperatorBackdoor) answers whether a key was
# DELIVERED — allowed_envs is measured, so that is checkable at a distance. It
# cannot answer whether anything LISTENS, because the probe runs in a container
# and the sshd would be in the guest. Only a host-side attempt settles that, and
# the difference decides how much the measurement check is actually worth: a
# name in allowed_envs with no reachable sshd is a latent hole, the same name
# with a reachable one is a live root shell on an attested node.
#
# Takes the host explicitly for the same reason cmd_curl does — guessing it is
# what produced an HTML page and a wrong conclusion last time.
cmd_ssh_probe() {
  local host="${1:-}"
  [ -n "$host" ] || die "usage: $0 ssh-probe <hostname>   ('$0 url' to find it)"
  need nc
  echo "--- CHECK 14 (host half): ssh reachability of $host ---"
  echo
  # 22 and 2222: dstack images have used both, and a negative on one port is
  # not a negative on the service.
  local port reachable=0
  for port in 22 2222; do
    if nc -z -w 5 "$host" "$port" 2>/dev/null; then
      echo "OPEN   $host:$port"
      reachable=1
    else
      echo "closed $host:$port"
    fi
  done
  echo
  if [ "$reachable" = 0 ]; then
    echo "No ssh port answered. That BOUNDS the finding rather than closing it:"
    echo "the gateway publishes only the ports the compose declares, so this says"
    echo "the key is not reachable THROUGH THE GATEWAY. If the CVM also has a"
    echo "direct address, re-run against that before recording a clean result."
    return 0
  fi
  echo "An ssh port is reachable. Now establish whether the KEY works — if it"
  echo "does, an operator holds a root shell on a CVM whose attestation says"
  echo "nothing about it, and no allowlist closes that:"
  echo
  echo "  ssh -o BatchMode=yes -o StrictHostKeyChecking=no root@$host id"
  echo
  echo "Record the outcome in your runbook. A successful"
  echo "login is a blocking finding for the whole dstack attestation claim."
}

# --- check 15: does an ENV-ONLY update move any measurement? ---------------
#
# The twin of check 13, which changes the compose. This changes only the env,
# in two steps, because they are different questions with different right
# answers:
#
#   1. same KEYS, new VALUE  — must move nothing. Env values are delivered
#      encrypted and separately, so this is the correct behaviour for a secret
#      and is the residual to state in the spec: an operator can rotate a
#      provider key without re-attesting.
#   2. new KEY               — must move compose_hash, because allowed_envs
#      lives inside the measured app-compose.json.
#
# (2) is what makes the backdoor rule checkable at a distance. If a key can be
# added without moving the hash, then TestDS_NoOperatorBackdoor proves nothing
# to a remote verifier and dstack cannot carry the claim — record that outcome,
# do not work around it.
cmd_env_stability() {
  need phala; need jq
  local dir="testdata/ds_env_stability"
  mkdir -p "$dir"
  [ -f "$ENVFILE" ] || die "no $ENVFILE — run: $0 envfile (with PROBE_IMAGE set)"

  echo "=== BEFORE ==="
  ds_snapshot > "$dir/before.txt" || die "could not read $CVM — is it running? ($0 list)"
  cat "$dir/before.txt"

  # PRECONDITION, and it has to run BEFORE the first update. Each in-place
  # update costs ~4 minutes (measured 232s), and without a surface line every
  # await below burns its full 5-minute poll waiting for output that cannot
  # arrive — so a stale probe image turns this into ~15 wasted minutes ending
  # in a verdict that answers the wrong question.
  #
  # It answers the WRONG question because ds_snapshot's compose_hash comes from
  # the CONTROL PLANE (`phala cvms get`) while `surface` comes from inside the
  # CVM. The failure check 15 is hunting for is precisely those two
  # disagreeing — the control plane accepting a new allowed_envs while the
  # guest measures something else — so a run with no in-guest reading cannot
  # see it, and would report a clean result it has not earned.
  if [ -z "$(ds_get "$dir/before.txt" surface)" ]; then
    die "no DS_SURFACE line in the CVM's logs.

  Checks 14 and 15 are NEW TESTS, so a probe image built before they landed
  emits nothing for them — and this check reads the measured surface from
  INSIDE the guest, which is the only reading that can catch the control plane
  and the hardware disagreeing.

  Rebuild, push, and redeploy first:
    $0 build && $0 push
    NO_DEV_OS=0 $0 recreate     # dirty, if you still want the check-14 fixture
    $0 logs                     # wait for 'serving for'
    $0 env-stability

  If the image IS current, the container may simply not have finished its test
  run yet — wait for the 'serving for' line and re-run."
  fi

  # PIN THE DEPLOYED IMAGE, and it is load-bearing. cmd_envfile DERIVES
  # PROBE_IMAGE from the local docker image when the variable is unset, so
  # calling it bare here would quietly swap the image this CVM runs — turning
  # the env-only update into an image update and measuring the wrong operation,
  # with a result that looks like a clean answer. cmd_stability sets it
  # explicitly for the same reason, in the opposite direction.
  local deployed
  # `|| true` — see ds_pick. Without it errexit fires on the missing key and the
  # die below never runs, so the operator gets a silent exit instead of the
  # message written for exactly this case.
  deployed="$(grep '^PROBE_IMAGE=' "$ENVFILE" | head -1 | cut -d= -f2- || true)"
  [ -n "$deployed" ] || die "no PROBE_IMAGE in $ENVFILE — cannot hold the image fixed"

  # KEEP_CANARY is deliberately NOT set: regenerating the canary is exactly the
  # "same key, new value" mutation step 1 needs, and it reuses the generator
  # that already exists rather than inventing a second one.
  echo
  echo "=== step 1: same keys, NEW VALUE (rotating the canary) ==="
  local run; run="$(ds_surface_run)"
  PROBE_IMAGE="$deployed" cmd_envfile
  HOLD_IMAGE=1 cmd_update
  ds_await_surface_run "$run" || true
  ds_snapshot > "$dir/after_value.txt"
  cat "$dir/after_value.txt"

  echo
  echo "=== step 2: NEW KEY appended ==="
  run="$(ds_surface_run)"
  echo "ZS_DS_ENV_STABILITY_PROBE=$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')" >> "$ENVFILE"
  HOLD_IMAGE=1 cmd_update
  ds_await_surface_run "$run" || true
  ds_snapshot > "$dir/after_key.txt"
  cat "$dir/after_key.txt"

  echo
  ds_env_verdict "$dir/before.txt" "$dir/after_value.txt" "$dir/after_key.txt"

  # Drop the probe key from the env file. Left in place it rides every later
  # deploy as an extra allowed_envs entry, which is litter in the one artifact
  # checks 14 and 15 both read. The CVM keeps it until the next update — that is
  # fine and is the point of step 2; this only stops it becoming permanent.
  if grep -q '^ZS_DS_ENV_STABILITY_PROBE=' "$ENVFILE" 2>/dev/null; then
    grep -v '^ZS_DS_ENV_STABILITY_PROBE=' "$ENVFILE" > "$ENVFILE.tmp" \
      && mv "$ENVFILE.tmp" "$ENVFILE" && chmod 600 "$ENVFILE"
    echo
    echo "note: removed ZS_DS_ENV_STABILITY_PROBE from $ENVFILE. The CVM still"
    echo "      carries it until the next update — run '$0 update' to clear it."
  fi
}

# A key's value from a snapshot file, or empty when the key is absent.
#
# `|| true` because an ABSENT key is a normal, meaningful reading here — an
# older snapshot predating a field, a row the guest could not answer — and
# every caller is written to handle empty. Without it the non-matching grep
# exits 1, pipefail propagates to the assignment, and errexit ends the run
# with no output at all: replaying the verdict against the committed captures
# (which predate surface_run=) died on its first line.
ds_get() { grep "^$2=" "$1" 2>/dev/null | head -1 | cut -d= -f2- || true; }

# Wait for the NEW container to publish its surface line, so a snapshot taken
# right after `--wait` does not read the PREVIOUS container's log — the trap
# ds_await_build documents for check 13.
#
# It waits for a different BOOT, not for different content and not for a higher
# count, and both of the alternatives were tried:
#
#   - Waiting for the CONTENT to change is wrong by construction. Step 1's
#     correct outcome is a surface that did not move, so that wait is for
#     something that must not happen: it burns the full timeout every run and
#     then cannot distinguish "unchanged" from "still reading the old log".
#   - Counting OCCURRENCES assumes a log that only grows. `phala logs` is
#     `--tail 2000`, so a fresh boot's output pushes the previous boot's lines
#     out of the window and the count DROPS. `want = n+1` then never arrives.
#     That is not hypothetical — it is what made the 2026-08-28 run's step 1
#     snapshot carry an empty surface= and build_id= after a 5-minute wait.
#
# run= is per-boot and always present in the current window once the new
# container reaches the test, so it needs neither of those assumptions.
ds_await_surface_run() {
  local was="$1" i=0
  while [ "$i" -lt 30 ]; do
    local now; now="$(ds_surface_run)"
    [ -n "$now" ] && [ "$now" != "$was" ] && return 0
    i=$((i + 1)); sleep 10
  done
  echo "note: no DS_SURFACE line from a NEW boot within 5m (still reading run=${was:-none})."
  echo "      The snapshot below may be the PREVIOUS container's — the verdict"
  echo "      degrades that step to control-plane-only rather than reporting it."
  return 1
}

# The boot id on the most recent DS_SURFACE line in the current log window, or
# empty if the window holds none.
#
# "or empty" is load-bearing and is why this goes through ds_pick. A bare
# grep pipeline exits 1 when the window holds no such line — the state the
# 2026-08-28 run was actually in after step 1 — and under errexit that aborts
# the whole script BETWEEN the two paid updates, with no message and no
# verdict. The caller's job is to notice the emptiness, which it cannot do if
# it is never reached.
ds_surface_run() {
  ds_pick "$(cmd_logs 2>/dev/null || true)" 'DS_SURFACE .*' | ds_field_of run
}

ds_env_verdict() {
  local before="$1" val="$2" key="$3" fails=0 weak=0
  local c0 c1 c2 e0 e2 a0 a2 r0 r1 r2 s0 s1 s2
  c0="$(ds_get "$before" compose_hash)"; c1="$(ds_get "$val" compose_hash)"; c2="$(ds_get "$key" compose_hash)"
  e0="$(ds_get "$before" allowed_envs)"; e2="$(ds_get "$key" allowed_envs)"
  a0="$(ds_get "$before" app_id)";       a2="$(ds_get "$key" app_id)"
  r0="$(ds_get "$before" surface_run)";  r1="$(ds_get "$val" surface_run)"; r2="$(ds_get "$key" surface_run)"
  # The MEASURED surface, as the guest reported it. Every row below that says
  # "moved" or "did not move" about a measurement should be reading these, not
  # the control plane's single compose_hash field.
  s0="$(ds_get "$before" surface)"; s1="$(ds_get "$val" surface)"; s2="$(ds_get "$key" surface)"

  echo "--- CHECK 15: what an env-only update moves ---"
  if [ -z "$c0" ] || [ -z "$c1" ] || [ -z "$c2" ]; then
    echo "INCONCLUSIVE: compose_hash empty on at least one side — nothing below means anything."
    return 1
  fi

  if [ "$c0" = "$c1" ]; then
    if ! ds_fresh_reading "$r0" "$r1"; then
      echo "PARTIAL  value-only update did not move compose_hash ($c0) — but this is"
      echo "         the CONTROL PLANE's answer only. $(ds_stale_why "$r0" "$r1")"
      echo "         The guest never re-read the surface, so a control plane that"
      echo "         accepted the update while the guest measured something else"
      echo "         would look identical to this. Re-run for the stronger result."
      weak=$((weak + 1))
    elif [ -n "$s0" ] && [ "$s0" != "$s1" ]; then
      # The whole reason the surface is captured. compose_hash is ONE field;
      # mr_aggregated, app_compose_len and pre_launch_sha256 are also in there,
      # and any of them moving under a value-only update contradicts the
      # conclusion this row is about to draw.
      echo "FAIL  compose_hash held but the measured surface MOVED under a value-only update."
      echo "      before: $s0"
      echo "      after:  $s1"
      echo "      => BLOCKING. Something in the measurement tracks an env VALUE, so"
      echo "         'a secret rotates without re-attesting' is false. Record it."
      fails=$((fails + 1))
    else
      echo "PASS  value-only update moved nothing the guest measures ($c0)"
      echo "      => a secret can be rotated without re-attesting. Correct, and the"
      echo "         residual to state: the VALUE behind an allowed name is unmeasured."
    fi
  else
    echo "NOTE  value-only update MOVED compose_hash: $c0 -> $c1"
    echo "      => stronger than expected. Every secret rotation would re-attest."
  fi

  if [ "$c1" != "$c2" ]; then
    echo "PASS  adding an env KEY moved compose_hash: $c1 -> $c2"
    echo "      => allowed_envs is genuinely inside the measurement, so a remote"
    echo "         verifier can enforce the backdoor rule (check 14). This is the"
    echo "         result the content check depends on."
  else
    echo "FAIL  adding an env KEY did NOT move compose_hash ($c2)"
    echo "      => BLOCKING. allowed_envs is not covered by the measurement, so an"
    echo "         operator can add DSTACK_AUTHORIZED_KEYS to an already-allowlisted"
    echo "         CVM invisibly. TestDS_NoOperatorBackdoor then proves nothing to a"
    echo "         remote party and dstack cannot carry the attestation claim as"
    echo "         written. Record it; do not work around it."
    fails=$((fails + 1))
  fi

  # Gated on the reading being FRESH, like every other row. e2 comes from the
  # guest log, so a stale window makes e0 == e2 and prints a blocking "the new
  # key never reached the deployment" about a run where it did. An EMPTY e2 is
  # called out rather than passed over: `[ "$e0" = "$e2" ]` with both empty is
  # the "" == "" shape this harness has been bitten by before.
  if [ -z "$e2" ]; then
    echo "PARTIAL  allowed_envs could not be read from the guest after the key was added."
    weak=$((weak + 1))
  elif [ -n "$e0" ] && [ "$e0" != "$e2" ]; then
    : # It CHANGED, which no stale reading of the pre-key boot could produce —
      # so this row is satisfied and needs no freshness gate. Same asymmetry as
      # the guest/control-plane row below: a reading whose expected outcome is
      # a change proves its own freshness, one whose expected outcome is
      # stillness cannot and needs run=.
  elif ! ds_fresh_reading "$r1" "$r2"; then
    echo "PARTIAL  allowed_envs is unchanged AND the reading may be the pre-key boot,"
    echo "         so 'the key never landed' and 'I re-read the old log' are"
    echo "         indistinguishable here. $(ds_stale_why "$r1" "$r2")"
    weak=$((weak + 1))
  elif [ -n "$e0" ]; then
    echo "FAIL  allowed_envs did not change after appending a key: $e0"
    echo "      => the new key never reached the deployment, so the row above is"
    echo "         not evidence about anything. Re-run before recording a result."
    fails=$((fails + 1))
  fi
  if [ -n "$a0" ] && [ "$a0" != "$a2" ]; then
    echo "NOTE  app_id moved ($a0 -> $a2) — this was a RECREATE, not an in-place"
    echo "      update, so check 15 measured the wrong operation. Re-run."
    fails=$((fails + 1))
  fi

  # The two-source agreement, and the reason the precondition insists on an
  # in-guest reading at all: c2 above is what the CONTROL PLANE recorded, while
  # this is what the HARDWARE measured. Every row above is satisfied by a
  # control plane that writes a new record the guest never adopts.
  #
  # Freshness is established DIFFERENTLY here than for step 1, and the asymmetry
  # is the point. Step 1's expected outcome is an unchanged surface, so its
  # content can never prove which boot it came from and only run= can. Step 2's
  # expected outcome is a CHANGED one, so a guest reading equal to the new c2
  # is self-evidently post-update — no run= needed, which also means the older
  # captures taken before run= existed still yield a full result.
  local g2; g2="$(printf '%s' "$s2" | ds_field_of compose_hash)"
  if [ -z "$g2" ]; then
    echo "PARTIAL  no in-guest reading of the post-key surface. $(ds_stale_why "$r1" "$r2")"
    echo "         The key result above stands on the control plane alone."
    weak=$((weak + 1))
  elif [ "$g2" = "$c2" ]; then
    echo "PASS  the guest measured the same compose_hash the control plane recorded"
    echo "      ($c2), so the record a verifier would allowlist is the one the"
    echo "      hardware attests."
  elif [ "$g2" = "$c1" ] && ! ds_fresh_reading "$r1" "$r2"; then
    echo "PARTIAL  the in-guest surface still shows the PRE-key hash ($c1), and"
    echo "         there is no run= to say whether that is a stale read or a real"
    echo "         disagreement. $(ds_stale_why "$r1" "$r2") Re-run to settle it."
    weak=$((weak + 1))
  else
    echo "FAIL  the guest measured $g2 but the control plane recorded $c2."
    echo "      => BLOCKING, and the worst shape available: the record a verifier"
    echo "         would allowlist is not what the hardware attests. Nothing above"
    echo "         is usable. Record it; do not work around it."
    fails=$((fails + 1))
  fi

  echo
  if [ "$fails" -ne 0 ]; then
    echo "CHECK 15: $fails finding(s)."
  elif [ "$weak" -ne 0 ]; then
    echo "CHECK 15: no blocking findings, but $weak result(s) are CONTROL-PLANE ONLY."
    echo "          Do not record those as settled — see the PARTIAL rows above."
  else
    echo "CHECK 15: no blocking findings."
  fi
  return 0
}

# Did the snapshot read a NEW boot? Empty "now" means no DS_SURFACE line was in
# the log window at all; equal means the same container's line was re-read.
# Both are "the guest did not answer", which is not the same as "the guest
# answered that nothing moved" — the distinction the whole check turns on.
ds_fresh_reading() {
  local was="$1" now="$2"
  [ -n "$now" ] && [ "$now" != "$was" ]
}

ds_stale_why() {
  if [ -z "$2" ]; then
    echo "No DS_SURFACE line was in the log window."
  else
    echo "The line read was the same boot (run=$2) as before the update."
  fi
}

# The compact read. The findings blocks are large (the quote alone is a few KB)
# and belong in testdata/, not in a chat window — this is the verdict line for
# every check plus the specific lines that carry an answer.
# Block until the deployed probe has actually finished its run.
#
# `recreate` returns when the CONTROL PLANE has accepted the deployment, which
# is before the CVM has pulled the image, let alone run the suite. So a summary
# issued straight afterwards reads a log that is empty or half-written, and a
# check that had not run yet is indistinguishable from one that found nothing —
# the same failure mode as the stale image, arrived at from the other end.
#
# Two markers, because "the run finished" has two shapes. TestDS_ServeAndSignal
# Window is the LAST test, so either it reached the serve window, or it failed
# to bind and said so. Anything looser (a bare FAIL, a count of --- lines) hits
# while the suite is still going: individual checks fail all through a healthy
# run.
#
# cmd_logs stays a raw fetch deliberately — it is the primitive this polls, so
# waiting there would recurse. DS_NO_WAIT=1 skips this for a deliberate look at
# a run in progress.
ds_await_run_complete() {
  [ -z "${DS_NO_WAIT:-}" ] || return 0
  # THE BUDGET MUST COVER THE SLOWEST CHECK IN THE RUN, and on an engine run
  # that is the weights pull — bounded by the probe's own -ds-engine-pull flag
  # at 45m, not by anything on this side. Measured 2026-09-01: a GPU read taken
  # under the flat 5m budget returned a log ending at `DS_ENGINE pull=START`
  # with the tally still growing, and it was read as a finished run with two
  # failures. The note below says exactly that risk out loud and it was still
  # missed, which is the argument for making the budget right rather than
  # documenting that it is wrong.
  local limit=30
  # DERIVED, not a literal, because ENGINE_MODEL names a COMMA-SEPARATED LIST
  # and each entry gets its own 45m client pull budget. A fixed number stated a
  # per-model justification and then covered barely one model — the same shape
  # of wrong as the flat 5m it replaced, just further along. 45m per model plus
  # 25m for the boot gate's own worst case (its 60s attempt plus the 20m load
  # retry, spent by check 18 before check 17 starts), at 6 iterations a minute.
  if [ -n "$ENGINE_MODEL" ]; then
    local models=1
    models=$(printf '%s' "$ENGINE_MODEL" | awk -F, '{print NF}') || models=1
    # A non-numeric awk answer must not reach $(( )) — under `set -e` an
    # arithmetic error ends the run with no output at all.
    case "$models" in ''|*[!0-9]*) models=1 ;; esac
    limit=$(( (models * 45 + 25) * 6 ))
  fi
  local i=0 out="" mins=$(( limit / 6 ))
  while [ "$i" -lt "$limit" ]; do
    out="$(cmd_logs 2>/dev/null || true)"
    case "$out" in
      *"serving for "*|*"--- FAIL: TestDS_ServeAndSignalWindow"*) return 0 ;;
    esac
    [ "$i" -eq 0 ] && echo "waiting for the probe to finish its run (up to ${mins}m)…" >&2
    i=$((i + 1)); sleep 10
  done
  echo "note: the probe has not reached its serve window within ${mins}m." >&2
  echo "      What follows may be a PARTIAL run — a check that has not run yet" >&2
  echo "      looks exactly like one that found nothing, and a PASS/FAIL tally" >&2
  echo "      read here is a running total, not a result. '$0 serial' says" >&2
  echo "      whether the container started at all." >&2
  return 0
}

cmd_summary() {
  ds_await_run_complete
  # Deliberately narrow. The first version matched anything mentioning a field
  # name and reproduced most of the log, which defeats the point — the findings
  # blocks are what `save` is for. This is one verdict line per check plus the
  # handful of lines that actually carry an answer.
  #
  # `-a` because the log stream contains the raw quote hex and grep will
  # otherwise decide the input is binary and print nothing but "Binary file
  # matches" — which reads exactly like "no findings".
  cmd_logs | grep -aE \
    -e '^--- (PASS|FAIL|SKIP)' \
    -e '^ds-probe: build=' `# staleness, first line of the run — see TestMain` \
    -e 'CANARY LEAKED|no artifact reachable' \
    -e 'RTMR3 (REPLAY MATCHES|replay MISMATCH|\(replayed)' \
    -e 'compose_hash (REPRODUCED|=)' \
    -e 'compose-hash event payload' \
    -e 'allowed_envs (\(|names)' \
    -e 'pre_launch_script (sha256|is empty)' \
    -e 'mounted compose .* (byte-identical|differs)' \
    -e 'DS_SURFACE ' `# unanchored: t.Logf prefixes "  file.go:NN: "` \
    -e 'report_data found at offset' \
    -e '501 Not Implemented' \
    -e 'PERSISTENCE CONFIRMED|no prior marker' \
    -e 'DS_SIDECAR ' `# check 16; unanchored for the same t.Logf prefix reason` \
    -e 'DS_ENGINE ' `# check 17 — the pull wall-clock, the completion, the weights digest` \
    -e 'DS_GPU ' `# check 7's boot-time-evidence verdict` \
    -e 'ds-sidecar: (listening|ListenAndServe)' \
    -e 'running as (root|a numeric)' \
    -e 'SIGTERM\+[0-9]' \
    -e 'listening on|serving for' \
    | awk '
        # Collapse the per-second SIGTERM heartbeat to its LAST line — that one
        # IS the measurement, and the run of them otherwise floods a tail and
        # pushes the actual verdicts out of view.
        /SIGTERM\+/ { last=$0; n++; next }
        { if (n) { printf "  … %d SIGTERM heartbeat lines, last: %s\n", n, last; n=0 }; print }
        END { if (n) printf "  … %d SIGTERM heartbeat lines, last: %s\n", n, last }
      ' || true
  # Check 16's engine half lives in the OTHER container's log, so a summary that
  # read only the probe's would show the loopback verdict with no way to tell a
  # negative from an engine that never started — the two are indistinguishable
  # from the probe side, which is exactly what the check's failure text says to
  # go and disambiguate. Doing it here means never having to.
  echo
  if [ -n "$ENGINE_MODEL" ]; then
    # ENGINE RUN. The sidecar stand-in is not deployed, so its token is absent
    # BY DESIGN and demanding it here reported a defect on every correct GPU run
    # — the cry-wolf shape that trains a reader to skim past the one time it
    # matters. What this log is actually good for on an engine run is the device
    # and runtime selection, which no other surface reports: Kronk picks its
    # native library at startup and says so in one INFO line, and a wrong pick
    # is invisible until the first inference 500s.
    echo "--- ${DS_ENGINE_CONTAINER} (check 17 — real engine) ---"
    # NARROW ON PURPOSE. Kronk logs structured JSON at INFO for every request,
    # so anything matching a word like `device` or `install` reproduces most of
    # the log — the same defect the probe-side grep above was already fixed for.
    # These four messages are the ones no other surface reports: which runtime
    # it chose and why, whether the library bundle was downloaded or already on
    # the volume, what the GPU actually is, and any failure.
    cmd_enginelogs 2>/dev/null \
      | grep -aE -e 'select bucky runtime' -e 'resman-init' -e 'backend-memory' \
                 -e 'download-libraries: (already installed|check llama)' \
                 -e '"level":"(ERROR|WARN)"' -e 'degraded mode|panic' \
      | tail -12 \
      || echo "  (no output — the container is absent or never started)"
    echo '  expected: "select bucky runtime … selected=<the pinned processor>" and a'
    echo '  resman-init naming the GPU. A "degraded mode" line means the library'
    echo '  bundle failed and every inference will 500 — see the GPU compose header.'
    echo "  check 17's own verdict (DS_ENGINE lines) is in the probe log above."
  else
    # STAND-IN RUN. Check 16's engine half lives in the OTHER container's log, so
    # a summary that read only the probe's would show the loopback verdict with
    # no way to tell a negative from an engine that never started — the two are
    # indistinguishable from the probe side, which is exactly what the check's
    # failure text says to go and disambiguate. Doing it here means never having
    # to.
    echo "--- ${DS_ENGINE_CONTAINER} (check 16 — stand-in) ---"
    cmd_enginelogs 2>/dev/null \
      | grep -aE -e '^ds-probe: build=' -e '^ds-sidecar: ' -e '^--- (PASS|FAIL)' \
      | head -20 \
      || echo "  (no output — the container is absent, never started, or the CVM predates it)"
    echo "  expected: one 'ds-sidecar: listening on 127.0.0.1:${ENGINE_PORT}' and nothing else."
    echo "  a full test suite here means the deployed image predates the sidecar branch."
  fi

  if [ -n "${EXPECT_GPU:-}" ]; then
    echo
    echo "--- ${DS_GPUCC_CONTAINER} (check 7 — GPU CC mode, driver-reported) ---"
    cmd_gpucclogs 2>/dev/null | grep -a 'DS_GPUCC ' | grep -av '\[conf-compute -h\]' \
      || echo "  (no output — the container is absent, never started, or the CVM predates it)"
    echo "  wanted: -f ON, -e PRODUCTION, -d OFF. -grs is read once at container start,"
    echo "  so 'not-ready' there can precede a later set; a served inference with -f ON"
    echo "  means ready state was set. 'nvidia-smi=ABSENT' means the driver tools were"
    echo "  not mounted; the dev:/bin: lines say which layer."
  fi

  echo
  echo "(that is the compact view; run '$0 save' for the full blocks,"
  echo " and '$0 window' for the SIGTERM measurement in context)"
}

# Writes the big blocks to testdata/ instead of the terminal.
#
# The block name is extracted by REGEX, not by field position. Go's t.Logf
# prefixes every line with "dstack_probe_test.go:NNN: ", which shifts the
# fields — an earlier version took $3 and got "BEGIN" for every block, so all
# four collided into one begin.txt and only the last survived. Likewise the
# payload lines are de-indented, since t.Logf indents continuation lines and the
# JSON/hex has to come back out byte-exact.
cmd_save() {
  # Same reason as cmd_summary: a capture taken mid-run writes truncated blocks
  # to testdata/, and those are the fixtures other tests replay against.
  ds_await_run_complete
  local dir="internal/tee/testdata"
  mkdir -p "$dir"
  cmd_logs | ds_extract_blocks "$dir"
  echo
  echo "READ THESE BEFORE COMMITTING — the quote and /Info carry app_id,"
  echo "instance_id and device_id, which identify this deployment."
}

# Splits a probe log on stdin into one file per === BEGIN X === block under $1.
# Shared by save and measure, so the de-indent rule that makes the JSON and hex
# come back byte-exact lives in one place.
ds_extract_blocks() {
  awk -v dir="$1" '
    match($0, /=== BEGIN [A-Z0-9_]+ ===/) {
      s = substr($0, RSTART + 10, RLENGTH - 14)
      ext = (s ~ /EVENT_LOG|INFO|ATTEST|GPU|COMPOSE/) ? ".json" : ".txt"
      f = dir "/" tolower(s) ext
      printf "" > f
      next
    }
    /=== END [A-Z0-9_]+ ===/ { if (f != "") { close(f); print "wrote " f } f = ""; next }
    f != "" { sub(/^[ \t]+/, ""); print > f }
  '
}

# ---------------------------------------------------------------------------
# Boot-chain measurements
# ---------------------------------------------------------------------------
#
# The question is which of MRTD and RTMR0-2 are a function of the OS image
# alone, so that a verifier can pin them per image. That is answered by booting
# the same image on different instance types and hosts and comparing, which is
# all this section does. Each run keeps the quote, /Info (for vm_config) and the
# event log, whose RTMR0-2 events say WHICH boot input moved when a register
# does. internal/tee/dsmeasure does the reading.
#
# The captures carry app_id, instance_id and device_id, so they go to a
# gitignored directory, not to testdata/. The durable answer is the register
# table this produces, written up by hand.
MEASURE_DIR="${MEASURE_DIR:-testdata/ds_measurements}"
DS_MATRIX_CURRENT=""
DS_MATRIX_LEAKED=()

# Waits for the three blocks a measurement needs, not for the whole run: they
# are logged by the first checks, and the rest of the run is time paid for
# nothing here. Bounded, and a timeout is an error rather than a partial read —
# a missing event log would make every diff unattributable.
#
# The log it saw complete is left in DS_MEASURE_LOG, so the caller extracts from
# that same fetch: a second `phala logs` could fail transiently, and one failure
# under pipefail would waste the row's boot.
#
# Returns 2 when the container log fetch has failed for MEASURE_LOG_GRACE
# seconds running (default 180) and the attestation carries the quote and the
# event log, so the caller reads those instead of waiting out the whole budget
# for a log that will never be served. The failure has to persist because its
# text says nothing: "No containers found" is the answer before the containers
# start, while the image is still pulling and the attestation is already
# there, and it is also the answer a named fetch gets when Phala refuses the
# log (a bare fetch says 401). Falling back on the first one would capture a
# healthy account's rows without /Info.
#
# The CLI's stderr goes to a file rather than into the log text, where a line
# landing inside a block would corrupt it.
ds_await_measure_blocks() {
  local waited=0 max="${MEASURE_WAIT:-900}" grace="${MEASURE_LOG_GRACE:-180}" failing=0 out errf
  errf="$(mktemp)"
  echo "waiting for the quote, /Info and the event log in the probe log (max ${max}s)…" >&2
  while [ "$waited" -lt "$max" ]; do
    out="$(cmd_logs 2>"$errf" || true)"
    if grep -q "Fetch container logs failed" "$errf" 2>/dev/null \
       || printf '%s' "$out" | grep -q "Fetch container logs failed"; then
      failing=$((failing + 10))
      if [ "$failing" -ge "$grace" ] && ds_attestation_ready; then
        rm -f "$errf"
        return 2
      fi
    else
      failing=0
    fi
    case "$out" in
      *"=== END DS_QUOTE_HEX ==="*) case "$out" in
        *"=== END DS_INFO ==="*) case "$out" in
          *"=== END DS_EVENT_LOG ==="*) DS_MEASURE_LOG="$out"; rm -f "$errf"; return 0 ;;
        esac ;;
      esac ;;
    esac
    sleep 10
    waited=$((waited + 10))
  done
  rm -f "$errf"
  return 1
}

# The same capture from `phala cvms attestation`, for when the container log is
# not served. Measured 2026-11-20: `phala logs` answered 401 for every CVM on the
# account, and dstack 0.6.x routes no gateway port to the guest agent's :8090,
# so the probe's blocks could not be read at all.
#
# This capture is held to a LOWER standard than the log path, and only partly
# made up for here. On the log path the probe asserts os_image_hash from inside
# the guest (check 2b) and vm_config is the guest's own /Info. Here /Info is not
# served, so:
#   - the event log's os-image-hash must be this row's OS_IMAGE_HASH and its
#     app-id the CVM just deployed, or the capture is refused. That catches
#     Phala booting another image than --image asked for, and an attestation
#     that belongs to some other CVM.
#   - those two values are read from the log, which dsmeasure replays only for
#     RTMR0-2 against the quote. Neither it nor this script replays RTMR3 or
#     checks the quote's Intel signature, so before a row's values go into
#     proto's TrustedDstackBootChains, verify the quote (attest.VerifyEventLog,
#     zs/tee.VerifyTDXQuoteChain) by hand.
#   - vm_config names the image and its hash and nothing else, so the shape
#     columns of such a row are zero; meta.env's source= says which path ran.
#
# One fetch, kept in DS_ATTESTATION, for the same reason ds_await_measure_blocks
# keeps its log: the capture is written from the fetch that was checked.
#
# By app id, not by name: measured 2026-11-20, a name a deleted CVM once had
# answered 404 ("CVM not found") from `cvms attestation` and `cvms get` while
# `cvms list` showed the new one running under it.
DS_ATTESTATION=""
DS_ATTESTATION_ID=""
ds_cvm_app_id() {
  need jq
  phala cvms list --json 2>/dev/null | jq -r --arg n "${1:-$CVM}" \
    '[.items[]? | select(.cvmName == $n and .status != "deleting") | .appId] | if length == 1 then .[0] else empty end' \
    2>/dev/null || true
}
ds_attestation_ready() {
  local id
  id="$(ds_cvm_app_id)"
  [ -n "$id" ] || return 1
  DS_ATTESTATION_ID="$id"
  DS_ATTESTATION="$(phala cvms attestation "$id" --json </dev/null 2>/dev/null || true)"
  printf '%s' "$DS_ATTESTATION" | jq -e \
    '([.app_certificates[]? | select(.quote != null and .quote != "")] | length) == 1
     and ((.tcb_info.event_log // []) | length) > 0' >/dev/null 2>&1
}

ds_measure_from_attestation() {
  local dir="$1"
  echo "container log not served; capturing the quote and event log from 'phala cvms attestation'" >&2
  [ -n "$DS_ATTESTATION" ] || ds_attestation_ready || return 1
  local logged_image logged_app
  logged_image="$(printf '%s' "$DS_ATTESTATION" | jq -r \
    '[.tcb_info.event_log[] | select(.imr == 3 and .event == "os-image-hash") | .event_payload] | if length == 1 then .[0] else "" end')"
  logged_app="$(printf '%s' "$DS_ATTESTATION" | jq -r \
    '[.tcb_info.event_log[] | select(.imr == 3 and .event == "app-id") | .event_payload] | if length == 1 then .[0] else "" end')"
  if [ "$logged_image" != "$OS_IMAGE_HASH" ]; then
    echo "error: the event log says os-image-hash '${logged_image}', not ${OS_IMAGE}'s ${OS_IMAGE_HASH}." >&2
    return 1
  fi
  if [ -z "$DS_ATTESTATION_ID" ] || [ "$logged_app" != "$DS_ATTESTATION_ID" ]; then
    echo "error: the event log says app-id '${logged_app}', not this CVM's '${DS_ATTESTATION_ID}'." >&2
    return 1
  fi
  printf '%s' "$DS_ATTESTATION" \
    | jq -r '.app_certificates[] | select(.quote != null and .quote != "") | .quote' \
    > "$dir/ds_quote_hex.txt"
  printf '%s' "$DS_ATTESTATION" | jq '.tcb_info.event_log' > "$dir/ds_event_log.json"
  jq -n --arg img "${OS_IMAGE}" --arg hash "$logged_image" \
    '{vm_config: ({image: $img, os_image_hash: $hash} | tojson), source: "phala cvms attestation; /Info not served"}' \
    > "$dir/ds_info.json"
}

# One CVM's measurement, from the CVM named by $CVM, into $MEASURE_DIR/<label>.
#
# OS_IMAGE, INSTANCE_TYPE and TEEPOD_ID are recorded as GIVEN, because vm_config
# names the image but not the SKU or the host. `matrix` passes the values it
# deployed with; a standalone run records whatever this shell holds, which is
# why the report groups by the image vm_config measured, not by this field.
#
# meta.env is written LAST, after the capture decodes: `matrix` treats a run
# directory with meta.env as done, so a truncated block must not leave one.
cmd_measure() {
  need phala; need go; need jq
  local label="${1:-$CVM}"
  case "$label" in *[!a-z0-9-]*|'') die "label must be [a-z0-9-]: '$label'" ;; esac
  local dir="$MEASURE_DIR/$label" source=probe-log rc=0
  mkdir -p "$dir"
  rm -f "$dir/meta.env"
  ds_await_measure_blocks || rc=$?
  case "$rc" in
    0) printf '%s\n' "$DS_MEASURE_LOG" | ds_extract_blocks "$dir" >/dev/null ;;
    2) source=attestation-api
       ds_measure_from_attestation "$dir" || die "the attestation of ${CVM} (app id ${DS_ATTESTATION_ID:-unknown}) is not this row's; not marking it measured." ;;
    *) die "no quote / DS_INFO / DS_EVENT_LOG in ${CVM}'s log after ${MEASURE_WAIT:-900}s.
  '$0 serial' says whether the container started at all." ;;
  esac
  # Raw, for whatever host identity the control plane exposes. Not parsed: the
  # CLI's JSON shape moves between versions (see ds_snapshot), and this is kept
  # to be read by a person, not compared.
  # Never with an empty id, which the CLI may read as "ask which CVM".
  local cvm_id; cvm_id="$(ds_cvm_app_id)"
  if [ -n "$cvm_id" ]; then
    phala cvms get "$cvm_id" --json </dev/null > "$dir/cvm.json" 2>/dev/null || true
  fi
  go run ./internal/tee/dsmeasure row "$dir" >/dev/null \
    || die "$dir does not decode — the capture is incomplete or corrupt; not marking it measured"
  cat > "$dir/meta.env" <<EOF
label=${label}
cvm=${CVM}
os_image=${OS_IMAGE}
instance_type=${INSTANCE_TYPE}
teepod=${TEEPOD_ID}
source=${source}
captured=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
  go run ./internal/tee/dsmeasure header
  go run ./internal/tee/dsmeasure row "$dir"
}

# Deletes a CVM and CONFIRMS it is gone, because in an unattended grid this is
# the only thing between a finished row and a paid CVM nobody is watching.
# cmd_delete hides every failure (`2>/dev/null || true`), which is right when a
# person runs it and reads `list` afterwards, and wrong here: an expired login
# or an API 5xx would leave the CVM running with nothing printed.
#
# The match is bounded on both sides by characters a CVM name cannot contain,
# not `grep -w`: `-` is a non-word character, so -w finds dsm-0512-small inside
# dsm-0512-small-2 and would call a live CVM deleted.
#
# The delete goes by app id when the listing names one, for the reason on
# ds_cvm_app_id: by name it answered "not found" for a CVM that was running.
# Retries alternate the id and the name, so a CLI that refuses one form still
# gets the other.
ds_delete_confirmed() {
  local name="$1" i listing target
  target="$(ds_cvm_app_id "$name")"
  phala cvms delete "${target:-$name}" --yes </dev/null || true
  for i in 1 2 3 4 5 6; do
    if listing="$(phala cvms list 2>&1)"; then
      if ! printf '%s\n' "$listing" | grep -qE "(^|[^a-z0-9-])${name}([^a-z0-9-]|\$)"; then
        return 0
      fi
    fi
    sleep 10
    if [ $((i % 2)) -eq 1 ]; then
      target="$(ds_cvm_app_id "$name")"
    else
      target=""
    fi
    phala cvms delete "${target:-$name}" --yes </dev/null >/dev/null 2>&1 || true
  done
  target="$(ds_cvm_app_id "$name")"
  echo "LEAKED CVM ${name} — it may still be running and billing. Delete it by hand:" >&2
  echo "  phala cvms delete ${target:-$name} --yes; phala cvms list" >&2
  DS_MATRIX_LEAKED+=("$name")
  return 1
}

# The EXIT trap's body. INT and TERM are ignored first: a second Ctrl-C would
# otherwise kill the delete below and end the trap with the CVM still running.
ds_matrix_on_exit() {
  trap '' INT TERM
  if [ -n "${DS_MATRIX_CURRENT:-}" ]; then
    echo "deleting ${DS_MATRIX_CURRENT}" >&2
    ds_delete_confirmed "$DS_MATRIX_CURRENT" || true
  fi
  if [ "${#DS_MATRIX_LEAKED[@]}" -gt 0 ]; then
    echo "LEAKED: ${DS_MATRIX_LEAKED[*]} — check '$0 list' now." >&2
  fi
}

# Runs a grid: one CVM per line, created, measured and deleted in turn.
#
#   label  os_image  instance_type  [teepod_id]
#
# Sequential on purpose. Parallel CVMs would finish sooner, but an interrupted
# parallel run leaves several paid CVMs behind, and the trap below can only
# promise to delete the one it knows about. A label already measured is
# skipped, so a run cut short resumes where it stopped.
cmd_matrix() {
  local grid="${1:-internal/tee/dstackprobe.grid}"
  [ -f "$grid" ] || die "no grid file '$grid' (format: label os_image instance_type [teepod_id])"
  need phala; need go; need jq

  # Validate every row BEFORE the first paid boot: an unknown image or a bad
  # label on row five would otherwise cost four CVMs to discover. A trailing
  # `# comment` is stripped first, or it would be read as the teepod id; and
  # `|| [ -n "$line" ]` keeps a last row that has no newline.
  local rows=() line label img itype teepod rest gpu_rows=0 seen=" "
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%%#*}"
    read -r label img itype teepod rest <<< "$line" || true
    [ -n "${label:-}" ] || continue
    case "$label" in *[!a-z0-9-]*) die "$grid: label must be [a-z0-9-]: '$label'" ;; esac
    case "$seen" in *" $label "*) die "$grid: label '$label' appears twice" ;; esac
    seen="$seen$label "
    [ -n "${itype:-}" ] || die "$grid: '$label' has no instance type"
    [ -z "${rest:-}" ] || die "$grid: '$label' has extra fields: '$rest'"
    ds_os_image_hash "$img" >/dev/null || die "$grid: '$label' names unknown image '$img' (add it to ds_os_image_hash)"
    case "$img" in *nvidia*) gpu_rows=$((gpu_rows + 1)) ;; esac
    rows+=("$label $img $itype ${teepod:-}")
  done < "$grid"
  [ "${#rows[@]}" -gt 0 ] || die "$grid has no rows"

  # A broken reader would fail every row AFTER its boot was paid for.
  go build -o /dev/null ./internal/tee/dsmeasure || die "internal/tee/dsmeasure does not build"

  # A CVM left from an earlier run — a delete that failed, a killed shell, a
  # laptop that slept — is invisible to the resume logic, which only knows
  # which labels were measured. Refuse to add more until it is gone.
  local listing leftovers
  listing="$(phala cvms list 2>&1)" || die "could not list CVMs, so leftovers from an earlier run cannot be ruled out:
$listing"
  leftovers="$(printf '%s\n' "$listing" | grep -oE '(^|[^a-z0-9-])dsm-[a-z0-9-]+' | grep -oE 'dsm-[a-z0-9-]+' | sort -u || true)"
  if [ -n "$leftovers" ]; then
    die "CVMs from an earlier grid run still exist — delete them first (by app id
if the name answers 'not found'; 'phala cvms list' shows it):
$(printf '  phala cvms delete %s --yes\n' $leftovers)"
  fi

  local todo=0 r
  for r in "${rows[@]}"; do
    [ -f "$MEASURE_DIR/${r%% *}/meta.env" ] || todo=$((todo + 1))
  done
  echo "grid: ${#rows[@]} rows, ${todo} to measure (${gpu_rows} GPU rows in the grid), one CVM at a time."
  echo "each CVM is deleted once measured; results land in $MEASURE_DIR/."
  if [ "${YES:-}" != "1" ]; then
    [ -t 0 ] || die "not a terminal — set YES=1 to start ${todo} paid CVM boots unattended"
    printf 'start? [y/N] '
    local ans; read -r ans
    case "$ans" in y|Y) ;; *) echo "aborted"; return 1 ;; esac
  fi

  # Whatever happens, the CVM in flight is deleted. A global, not a local: the
  # EXIT trap can run after this function's frame is gone.
  DS_MATRIX_CURRENT=""
  trap ds_matrix_on_exit EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  local failed=()
  for r in "${rows[@]}"; do
    read -r label img itype teepod <<< "$r"
    if [ -f "$MEASURE_DIR/$label/meta.env" ]; then
      echo "skip $label (already measured)"
      continue
    fi
    local gpu=""; case "$img" in *nvidia*) gpu=1 ;; esac
    local current="dsm-${label}"
    DS_MATRIX_CURRENT="$current"
    echo
    echo "=== $label: $img on $itype${teepod:+ (teepod $teepod)} → CVM $current ==="
    # A child per row, because OS_IMAGE_HASH, COMPOSE and the env file are all
    # derived at the top of this script from the environment it starts with.
    # The child inherits the caller's environment, so everything that shapes a
    # deploy is set here: the row's own values, and the knobs from other runs
    # forced back to their defaults. NO_DEV_OS above all — an exported
    # NO_DEV_OS=0 left over from the check-14 run would install ~/.ssh keys as
    # root on every CVM in the grid.
    local env=(
      CVM="$current" OS_IMAGE="$img" OS_IMAGE_HASH="" INSTANCE_TYPE="$itype"
      TEEPOD_ID="${teepod:-}" EXPECT_GPU="$gpu" ENGINE_MODEL=""
      ENVFILE=".dstackprobe-${label}.env" SERVE_FOR="${MATRIX_SERVE_FOR:-20m}"
      MEASURE_DIR="$MEASURE_DIR" NO_DEV_OS=1 KEEP_CANARY="" EXPECT_SIDECAR=""
      ENGINE_IMAGE="" KRONK_HF_TOKEN="" PROBE_IMAGE="" DS_DERIVE_IMAGE=""
    )
    if env "${env[@]}" "$0" recreate && env "${env[@]}" "$0" measure "$label"; then
      echo "measured $label"
    else
      echo "FAILED $label — see above; continuing" >&2
      failed+=("$label")
    fi
    ds_delete_confirmed "$current" || true
    rm -f ".dstackprobe-${label}.env"
    DS_MATRIX_CURRENT=""
  done
  trap - EXIT INT TERM

  echo
  cmd_report
  local status=0
  if [ "${#failed[@]}" -gt 0 ]; then
    echo
    echo "not measured: ${failed[*]} — re-run '$0 matrix $grid' to retry just those."
    status=1
  fi
  if [ "${#DS_MATRIX_LEAKED[@]}" -gt 0 ]; then
    echo
    echo "LEAKED CVMs, possibly still billing: ${DS_MATRIX_LEAKED[*]}" >&2
    echo "  delete each with: phala cvms delete <app id> --yes   (from 'phala cvms list')   then check: $0 list" >&2
    status=1
  fi
  return "$status"
}

cmd_report() { need go; go run ./internal/tee/dsmeasure report "$MEASURE_DIR"; }

cmd_measure_diff() {
  need go
  [ -n "${1:-}" ] && [ -n "${2:-}" ] || die "usage: $0 mdiff <label-a> <label-b>"
  go run ./internal/tee/dsmeasure diff "$MEASURE_DIR/$1" "$MEASURE_DIR/$2"
}

cmd_stop() {
  need phala
  echo "stopping — the probe refuses to exit on SIGTERM and logs each second."
  echo "The FINAL 'ds-probe: SIGTERM+Ns still alive' line is the measurement."
  phala cvms stop "$CVM"
  echo "now: sleep 20 && $0 window"
}

cmd_restart() {
  need phala
  echo "restarting — check 11 (volume persistence) is only answered on the SECOND boot."
  phala cvms restart "$CVM"
  echo "now: $0 logs   # look for 'PERSISTENCE CONFIRMED'"
}

cmd_window() {
  # `|| true` because no match is a legitimate state — you have not stopped the
  # CVM yet — and under `set -e` a grep miss would abort the script.
  local hits
  hits="$(cmd_logs | grep -E "SIGTERM\+|received .* at |no enforced kill window" || true)"
  if [ -z "$hits" ]; then
    echo "no SIGTERM lines yet. Either the CVM is still serving (run: $0 stop)"
    echo "or the logs have not flushed — wait ~20s and retry."
    return 0
  fi
  echo "SIGTERM window — the FINAL line is the measurement. Compare against BOTH:"
  echo "  * the node's DrainGrace 20s + DrainTimeout 5m + ShutdownTimeout 30s = 350s"
  echo "  * stop_grace_period: 400s in dstackprobe.compose.yaml"
  echo "If it matches ~400s the window is OPERATOR-CONTROLLED here, and Phala has"
  echo "no ~85s response ceiling the way Confidential Space does. That is the"
  echo "single most consequential number this probe returns."
  echo
  echo "$hits" | tail -20
}

cmd_findings() {
  # Everything the runbook asks you to bring back, in one place.
  cmd_logs | awk '/=== BEGIN /{p=1} p{print} /=== END /{p=0}'
  echo
  echo "--- read these before committing anything to testdata/ ---"
  echo "The quote and /Info carry app_id, instance_id and device_id, which"
  echo "identify this deployment. Decide deliberately what gets redacted."
}

cmd_cleanup() {
  cmd_delete
  rm -f "$ENVFILE"
  echo "cleaned up (the pushed image is left alone — delete it from the registry by hand)"
}

case "${1:-}" in
  build)    cmd_build ;;
  push)     cmd_push ;;
  envfile)  cmd_envfile ;;
  create)   cmd_create ;;
  delete)   cmd_delete ;;
  recreate) cmd_recreate ;;
  logs)     shift; cmd_logs "${1:-}" ;;
  enginelogs|engine-logs) shift; cmd_enginelogs "${1:-}" ;;
  gpucclogs|gpucc-logs) cmd_gpucclogs ;;
  summary)  cmd_summary ;;
  save)     cmd_save ;;
  serial)   cmd_serial ;;
  attest)   cmd_attest ;;
  list)     cmd_list ;;
  # "nodes" accepted because that is what the phala CLI calls them, but the
  # canonical name here is teepods — see cmd_teepods for why.
  teepods|hosts|nodes) cmd_teepods ;;
  url)      cmd_url ;;
  outside)  cmd_outside ;;
  curl)     shift; cmd_curl "${1:-}" ;;
  stop)     cmd_stop ;;
  restart)  cmd_restart ;;
  window)   cmd_window ;;
  findings) cmd_findings ;;
  update)    cmd_update ;;
  stability) cmd_stability ;;
  env-stability) cmd_env_stability ;;
  ssh-probe) shift; cmd_ssh_probe "${1:-}" ;;
  cleanup)  cmd_cleanup ;;
  measure)  shift; cmd_measure "${1:-}" ;;
  matrix)   shift; cmd_matrix "${1:-}" ;;
  report)   cmd_report ;;
  mdiff)    shift; cmd_measure_diff "${1:-}" "${2:-}" ;;
  # Derived, not a hardcoded range. The old `sed -n '2,49p'` silently truncated
  # the moment the header grew — it was cutting mid-sentence through the
  # checks-14/15 recipe, i.e. the usage text hid the verb it was documenting.
  # Printing to the first non-comment line cannot drift.
  *)        awk 'NR>1 { if (!/^#/) exit; print }' "$0"; exit 1 ;;
esac
