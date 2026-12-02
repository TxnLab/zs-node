# Phala / dstack probe container. Throwaway — this is a spike, not a shipped
# image. Build context is the repository root:
#
#   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -tags dstackprobe -o dstackprobe ./internal/tee/
#   docker build --platform=linux/amd64 -f internal/tee/dstackprobe.Dockerfile -t <repo>/dstackprobe:v1 .
#
# Compose (the artifact dstack hashes into RTMR3): dstackprobe.compose.yaml

# debian-slim rather than distroless on purpose, same reasoning as
# csprobe.Dockerfile: the probe shells out to nvidia-smi on the GPU run, and on
# a distroless base a missing binary is indistinguishable from a driver that was
# never injected — which is one of the things we are here to find out. A shell
# also makes a failed first run diagnosable.
FROM debian:stable-slim

# ca-certificates is NOT needed to reach the guest agent (that is a unix socket
# on the local filesystem), unlike the CS probe which had to fetch Google's PKI
# root over TLS. It is here only so a failed run can be diagnosed with an
# outbound request rather than guessed at.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY dstackprobe /dstackprobe

# Stands in for "a new commit hash in the container" during the URL-stability
# check (check 13). It is baked into the IMAGE rather than passed at deploy
# time on purpose: env is delivered separately from the compose, so a value
# injected at deploy could not distinguish "the control plane accepted a new
# compose" from "a new container is actually running". Tied to the image, the
# value the probe reports is a property of the digest and nothing else.
ARG ZS_DS_BUILD_ID=dev
ENV ZS_DS_BUILD_ID=${ZS_DS_BUILD_ID}

# The persistence check (check 11) writes here; the compose mounts a named
# volume at this path. Created with the probe's uid so a non-root process can
# write to it — a volume mounted over it inherits this ownership on first
# creation, which is what makes USER below workable.
RUN mkdir -p /data && chown 1000:1000 /data

# Inbound reachability check (check 12). Phala's gateway maps this.
EXPOSE 9090

# Settles GCP open question 2, which two csprobe runs left untested: every
# Confidential Space run reported uid=0 only because csprobe.Dockerfile set no
# USER, so "can the workload run as a numeric non-root UID" was never actually
# answered there. A real node image must not run as root, so answer it here.
# TestDS_Environment FAILS if this is not in effect, which is deliberate — a
# silently-root run would otherwise read as a pass.
USER 1000:1000

# -test.timeout=0 because TestDS_ServeAndSignalWindow intentionally outlives
# Go's 10m default while waiting for SIGTERM.
# -test.run TestDS_ so the tee package's ordinary unit tests stay out of the
# findings log.
ENTRYPOINT ["/dstackprobe", "-test.v", "-test.timeout=0", "-test.run", "TestDS_"]
