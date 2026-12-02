#!/usr/bin/env bash
# Driver for the Confidential Space probe. Run subcommands instead of copying
# gcloud invocations out of a document — backslash continuations do not survive
# a terminal copy, which is why this file exists.
#
#   ./csprobe.sh build            # go test -c + docker build (linux/amd64)
#   ./csprobe.sh push             # tag + push to Artifact Registry, print digest
#   ./csprobe.sh create           # create the CVM (see IMAGE_FAMILY / SERVE_FOR)
#   ./csprobe.sh list             # which csprobe instances exist, and where
#   ./csprobe.sh logs [-f]        # container stdout, SCOPED to $INSTANCE/$ZONE
#   ./csprobe.sh serial           # launcher output (works even if the container never starts)
#   ./csprobe.sh ip               # external IP
#   ./csprobe.sh curl             # check 8: inbound reachability
#   ./csprobe.sh stop             # check 2: SIGTERM window — read logs right after
#   ./csprobe.sh start            # boot the SAME disk again
#   ./csprobe.sh restart          # check 12: stop + start — 2nd boot is the answer
#   ./csprobe.sh window           # print the last observed SIGTERM+Ns line
#   ./csprobe.sh recreate         # delete + create in one step (DESTROYS the disk)
#   ./csprobe.sh gpu-zones        # zones offering nvidia-h100-80gb
#   ./csprobe.sh gpu-sweep        # try every such zone until a create succeeds
#   ./csprobe.sh cleanup          # delete instance, firewall rule, repo, SA
#
# Typical CPU run:
#   ./csprobe.sh build && ./csprobe.sh push && ./csprobe.sh recreate
#   ./csprobe.sh logs             # wait for "serving for 45m0s"
#   ./csprobe.sh curl
#   ./csprobe.sh stop && sleep 20 && ./csprobe.sh window
#
# Persistence run (check 12 — needs TWO boots, and the two kinds differ):
#   RESTART_POLICY=Always SERVE_FOR=3m PD=1 ./csprobe.sh recreate
#   ./csprobe.sh logs             # two container cycles => crash-restart answer
#   ./csprobe.sh curl             # repeated 3m windows make check 8 unhurried
#   ./csprobe.sh restart          # then logs again => VM-restart answer
#
# GPU run — Spot capacity is scarce, so sweep zones rather than picking one:
#   MACHINE=a3-highgpu-1g CC_TYPE=TDX GPU=1 INSTANCE=csprobe-gpu ./csprobe.sh gpu-sweep
#
# Run from the repository root.

set -euo pipefail

PROJECT="${PROJECT:?set PROJECT to the GCP project to probe in}"
REGION="${REGION:-us-central1}"
ZONE="${ZONE:-us-central1-b}"
REPO="${REPO:-csprobe}"
SA="${SA:-csprobe-workload}"
INSTANCE="${INSTANCE:-csprobe-cpu}"
TAG="${TAG:-v2}"

# confidential-space (production) or confidential-space-debug. Production is the
# one the memo's conclusions have to rest on; debug is for diagnosing a failure.
IMAGE_FAMILY="${IMAGE_FAMILY:-confidential-space}"
MACHINE="${MACHINE:-n2d-standard-4}"
CC_TYPE="${CC_TYPE:-SEV}"           # SEV (AMD) or TDX (Intel). GPU requires TDX.
GPU="${GPU:-0}"                     # 1 => a3-highgpu-1g extras
SERVE_FOR="${SERVE_FOR:-45m}"       # must outlast you noticing + curl + stop

# Check 12 needs TWO boots, and the two ways to get a second one differ in what
# they prove. RESTART_POLICY=Always makes the launcher re-run the container
# within ONE VM boot, so it answers the crash-restart case in minutes (pair it
# with a short SERVE_FOR — the container only exits when the serve window
# closes). `$0 restart` stops and starts the VM instead, which is where Google
# documents the disk being re-encrypted under a new ephemeral key. Run both.
RESTART_POLICY="${RESTART_POLICY:-Never}"   # Never | Always | OnFailure
# PD=1 attaches a persistent disk so check 12 can report whether one is even
# visible to the workload. tee-mount documents type/source as tmpfs-only, so
# the expected answer is that it is not — and "cannot attach" vs "attached but
# never surfaced to the container" is exactly what needs distinguishing.
PD="${PD:-0}"

IMAGE="${REGION}-docker.pkg.dev/${PROJECT}/${REPO}/${REPO}"
LOG_NAME="projects/${PROJECT}/logs/confidential-space-launcher"

die() { echo "error: $*" >&2; exit 1; }

digest() {
  gcloud artifacts docker images describe "${IMAGE}:${TAG}" \
    --project="$PROJECT" --format='value(image_summary.digest)'
}

cmd_build() {
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go test -c -tags csprobe -o csprobe ./internal/tee/
  docker build --platform=linux/amd64 \
    -f internal/tee/csprobe.Dockerfile -t "${REPO}:${TAG}" .
  rm -f csprobe
  echo "built ${REPO}:${TAG}"
}

cmd_push() {
  docker tag "${REPO}:${TAG}" "${IMAGE}:${TAG}"
  docker push "${IMAGE}:${TAG}"
  echo "digest: $(digest)"
}

cmd_create() {
  local d
  d="$(digest)" || die "cannot resolve digest — run: $0 push"
  [ -n "$d" ] || die "empty digest for ${IMAGE}:${TAG}"

  # Single string, ^~^ delimiter: the values contain commas, and getting this
  # wrong truncates the metadata silently rather than erroring.
  local md="^~^tee-image-reference=${IMAGE}@${d}"
  md+="~tee-container-log-redirect=cloud_logging"
  md+="~tee-env-ZS_CS_EXPECT_DIGEST=${d}"
  md+="~tee-env-ZS_CS_PROBE_ALLOWED=allowed-value"
  md+="~tee-env-ZS_CS_SERVE_FOR=${SERVE_FOR}"
  md+="~tee-restart-policy=${RESTART_POLICY}"

  local args=(
    compute instances create "$INSTANCE"
    --project="$PROJECT" --zone="$ZONE"
    --machine-type="$MACHINE"
    --confidential-compute-type="$CC_TYPE"
    --maintenance-policy=TERMINATE
    --shielded-secure-boot
    --image-project=confidential-space-images
    --image-family="$IMAGE_FAMILY"
    --service-account="${SA}@${PROJECT}.iam.gserviceaccount.com"
    --scopes=cloud-platform
    --tags=csprobe
  )

  if [ "$GPU" = "1" ]; then
    # a3-highgpu-1g is Spot-or-Flex-start only, and the driver install needs room.
    md+="~tee-install-gpu-driver=true"
    # Without this TestCS_GPU logs a NOTE and PASSES without asserting anything —
    # the one outcome worse than a failure, because it reads as an answer.
    md+="~tee-env-ZS_CS_EXPECT_GPU=1"
    args+=( --provisioning-model=SPOT --boot-disk-size=30G )
  fi

  if [ "$PD" = "1" ]; then
    # auto-delete so a forgotten disk cannot outlive the instance and bill.
    args+=( --create-disk="name=${INSTANCE}-state,size=10GB,type=pd-balanced,auto-delete=yes" )
  fi

  args+=( --metadata="$md" )
  gcloud "${args[@]}"
  echo
  echo "created. image_family=${IMAGE_FAMILY} serve_for=${SERVE_FOR} restart_policy=${RESTART_POLICY} pd=${PD}"
  echo "next: $0 logs   # wait for 'serving for ${SERVE_FOR}', then: $0 curl && $0 stop"
}

cmd_delete() {
  gcloud compute instances delete "$INSTANCE" \
    --project="$PROJECT" --zone="$ZONE" --quiet 2>/dev/null || true
}

cmd_recreate() { cmd_delete; cmd_create; }

# a3-highgpu-1g Spot capacity is frequently exhausted in any one zone, and the
# stockout error carries zonesAvailable:'' — Google does not suggest an
# alternative, so sweeping is on us. Discovers the zones that offer the
# accelerator at all, then tries each until a create succeeds.
cmd_gpu_zones() {
  if [ -n "${GPU_ZONES:-}" ]; then
    echo "$GPU_ZONES" | tr ',' ' '
    return
  fi
  gcloud compute accelerator-types list \
    --project="$PROJECT" \
    --filter="name=nvidia-h100-80gb" \
    --format='value(zone)' 2>/dev/null | sort -u | tr '\n' ' '
}

cmd_gpu_sweep() {
  local zones z rc
  zones="$(cmd_gpu_zones)"
  [ -n "$zones" ] || die "no zones offer nvidia-h100-80gb (or the list call failed)"
  echo "trying zones: $zones"
  for z in $zones; do
    echo "=== $z"
    ZONE="$z" cmd_delete

    # gcloud output is NOT captured — a stockout message is the useful part and
    # hiding it inside an `if` condition is why a failed sweep looked like a
    # successful one. `set +e` around it so a failure advances the loop.
    set +e
    ZONE="$z" cmd_create
    rc=$?
    set -e

    # Do NOT trust the exit code alone: verify the instance actually exists.
    # A create that reports success but leaves nothing behind is the exact
    # confusion this sweep produced on 2026-08-24.
    if [ $rc -eq 0 ] && gcloud compute instances describe "$INSTANCE" \
         --project="$PROJECT" --zone="$z" --format='get(name)' >/dev/null 2>&1; then
      echo
      echo "SUCCESS in $z (instance verified present)"
      echo "run every later command with ZONE=$z, e.g.:"
      echo "  ZONE=$z INSTANCE=$INSTANCE $0 logs"
      return 0
    fi
    [ $rc -eq 0 ] && echo "--- $z: create reported success but no instance exists — treating as failure"
    echo "--- $z unavailable, next"
  done
  echo
  echo "every zone is out of Spot capacity. Options, in order of effort:"
  echo "  1. retry later — Spot stockouts clear on their own"
  echo "  2. Flex-start: an instance template + MIG resize request that QUEUES for"
  echo "     capacity instead of failing"
  echo "  3. record the stockout as the finding"
  return 1
}

cmd_logs() {
  # logName, not resource.type — a resource filter alone matches nothing here.
  # And the payload is jsonPayload.MESSAGE, so value(textPayload) prints blanks.
  #
  # SCOPE TO THE INSTANCE. logName alone returns every Confidential Space run in
  # the project, so a fresh run's output is buried under older ones and you end
  # up reading a previous run's findings as if they were this one's. That
  # happened on 2026-08-24 and cost a debugging cycle.
  #
  # freshness is a plain variable, NOT an array: macOS ships bash 3.2, where
  # expanding an empty array under `set -u` is an unbound-variable error.
  local fresh="${FRESHNESS:-2h}"
  [ "${1:-}" = "-f" ] && fresh=10m

  local filter="logName=\"${LOG_NAME}\""
  local iid
  iid="$(gcloud compute instances describe "$INSTANCE" \
    --project="$PROJECT" --zone="$ZONE" --format='get(id)' 2>/dev/null || true)"
  if [ -n "$iid" ]; then
    filter="${filter} AND resource.labels.instance_id=\"${iid}\""
    echo "# ${INSTANCE} (${ZONE}) id=${iid} freshness=${fresh}" >&2
  else
    echo "# WARNING: ${INSTANCE} not found in ${ZONE} — showing UNSCOPED logs for" >&2
    echo "#   the whole project, which WILL include older runs. Check the" >&2
    echo "#   timestamps, and confirm the instance exists: $0 list" >&2
  fi

  # Timestamps included so a stale entry is visible rather than plausible.
  gcloud logging read "$filter" \
    --project="$PROJECT" --limit=2000 --freshness="$fresh" --order=asc \
    --format='value(timestamp,jsonPayload.MESSAGE,textPayload)'
}

cmd_list() {
  gcloud compute instances list --project="$PROJECT" \
    --filter="name~csprobe" --format='table(name,zone,status,creationTimestamp)'
}

cmd_serial() {
  gcloud compute instances get-serial-port-output "$INSTANCE" \
    --project="$PROJECT" --zone="$ZONE" | tail -"${LINES:-120}"
}

cmd_ip() {
  gcloud compute instances describe "$INSTANCE" \
    --project="$PROJECT" --zone="$ZONE" \
    --format='get(networkInterfaces[0].accessConfigs[0].natIP)'
}

cmd_curl() {
  local ip; ip="$(cmd_ip)"
  [ -n "$ip" ] || die "no external IP"
  echo "GET http://${ip}:9090/"
  curl -sS --max-time 5 "http://${ip}:9090/" || die \
    "unreachable — check the firewall rule allows tcp:9090 from your IP to tag csprobe"
}

cmd_stop() {
  echo "stopping — the probe refuses to exit on SIGTERM and logs each second."
  gcloud compute instances stop "$INSTANCE" --project="$PROJECT" --zone="$ZONE"
  echo "now: sleep 20 && $0 window"
}

cmd_start() {
  gcloud compute instances start "$INSTANCE" --project="$PROJECT" --zone="$ZONE"
  echo "started. now: $0 logs   # look for 'PERSISTENCE CONFIRMED'"
}

# NOT `recreate`, which is delete + create and therefore destroys the boot disk
# along with anything check 12 wrote to it. This is the only path that gives a
# second boot of the SAME disk.
cmd_restart() {
  echo "restarting — check 12 (persistence) is only answered on the SECOND boot."
  cmd_stop
  echo "waiting for TERMINATED before start..."
  local i status
  for i in $(seq 1 60); do
    status="$(gcloud compute instances describe "$INSTANCE" \
      --project="$PROJECT" --zone="$ZONE" --format='value(status)')"
    [ "$status" = "TERMINATED" ] && break
    sleep 5
  done
  [ "$status" = "TERMINATED" ] || die "instance still $status after 5m — not starting"
  cmd_start
}

cmd_window() {
  # `|| true` because no match is a legitimate state — you have not stopped the
  # instance yet — and under `set -e` a grep miss would abort the script.
  local hits
  hits="$(cmd_logs | grep -E "SIGTERM\+|received .* at |no enforced kill window" || true)"
  if [ -z "$hits" ]; then
    echo "no SIGTERM lines yet. Either the instance is still serving (run: $0 stop)"
    echo "or the logs have not flushed — wait ~20s and retry."
    return 0
  fi
  echo "SIGTERM window (the FINAL line is the measurement — compare against the"
  echo "node's DrainGrace 20s + DrainTimeout 5m + ShutdownTimeout 30s = 350s default):"
  echo "$hits" | tail -20
}

cmd_cleanup() {
  cmd_delete
  gcloud compute firewall-rules delete csprobe-9090 --project="$PROJECT" --quiet 2>/dev/null || true
  gcloud artifacts repositories delete "$REPO" --project="$PROJECT" --location="$REGION" --quiet 2>/dev/null || true
  gcloud iam service-accounts delete "${SA}@${PROJECT}.iam.gserviceaccount.com" --project="$PROJECT" --quiet 2>/dev/null || true
  echo "cleaned up"
}

case "${1:-}" in
  build)    cmd_build ;;
  push)     cmd_push ;;
  create)   cmd_create ;;
  delete)   cmd_delete ;;
  recreate) cmd_recreate ;;
  gpu-zones) cmd_gpu_zones; echo ;;
  gpu-sweep) cmd_gpu_sweep ;;
  logs)     shift; cmd_logs "${1:-}" ;;
  list)     cmd_list ;;
  serial)   cmd_serial ;;
  ip)       cmd_ip ;;
  curl)     cmd_curl ;;
  stop)     cmd_stop ;;
  start)    cmd_start ;;
  restart)  cmd_restart ;;
  window)   cmd_window ;;
  cleanup)  cmd_cleanup ;;
  *)        sed -n '2,38p' "$0"; exit 1 ;;
esac
