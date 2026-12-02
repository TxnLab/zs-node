# Confidential Space probe container. Throwaway — this is a spike, not a
# shipped image. Build context is the repository root:
#
#   CGO_ENABLED=0 go test -c -tags csprobe -o csprobe ./internal/tee/
#   docker build -f internal/tee/csprobe.Dockerfile -t <ar-repo>/csprobe:v1 .

# debian-slim rather than distroless on purpose. The probe shells out to
# nvidia-smi on the GPU run, and on a distroless base a missing binary is
# indistinguishable from a driver that was never injected — which is one of the
# things we are here to find out. A shell also makes a failed first run
# diagnosable on the debug image family.
FROM debian:stable-slim

# Needed only so the probe can fetch the Confidential Space PKI root over TLS.
# That fetch is optional (the root fingerprint is pinned in the probe and it
# degrades to a fingerprint-only check), but without a CA bundle we would be
# reporting a NOTE about our own image rather than about the platform.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY csprobe /csprobe

# Check 12's writable-layer marker lives here. It is a directory the IMAGE
# creates, so it always exists and is always on the container's own writable
# layer — never a mount. /data is deliberately NOT created for the opposite
# reason: on this platform its presence would be evidence that something
# mounted it. Creating both here would collapse the two questions check 12
# exists to keep apart.
RUN mkdir -p /state && chown 1000:1000 /state

# Inbound reachability check. The launcher blocks all inbound by default; a VPC
# firewall rule still has to allow this port (see the runbook).
EXPOSE 9090

# --- launch policies -------------------------------------------------------
# These are the image AUTHOR's constraints on what a workload OPERATOR may
# change at deploy time, and probing them is check 9: as image publisher we want
# to know how tightly we could bind an operator on a real node image.
#
# allow_env_override is an allowlist. ZS_CS_PROBE_BLOCKED is deliberately NOT
# listed — the runbook passes both vars via tee-env-*, and the probe fails if
# the un-allowlisted one arrives anyway.
#
# ZS_CS_EXPECT_DIGEST is here because the pushed digest cannot be known at build
# time, so it has to arrive at deploy time — and tee-env- is the correct lever
# for that rather than tee-cmd, which overrides Docker CMD (not ENTRYPOINT) and
# would hand the binary a duplicate arg list.
#
# ZS_CS_STATE_PATH is here for the same reason: check 12 has to be pointed at
# whatever path a given deployment mounted (if any), and the entrypoint is
# locked under allow_cmd_override=false, so a flag cannot carry it.
LABEL "tee.launch_policy.allow_env_override"="ZS_CS_PROBE_ALLOWED,ZS_CS_EXPECT_DIGEST,ZS_CS_SERVE_FOR,ZS_CS_EXPECT_GPU,ZS_CS_STATE_PATH"
# Default is already false; stated explicitly because it is the property that
# stops an operator swapping the entrypoint out from under an attested digest.
LABEL "tee.launch_policy.allow_cmd_override"="false"
# Without this the launcher may refuse the tee-container-log-redirect metadata,
# and the probe's entire output is its findings.
LABEL "tee.launch_policy.log_redirect"="always"

# Settles an open deployment question,
# which two earlier csprobe runs left untested rather than answered: every run
# reported uid=0 only because this file set no USER, so "can the workload run as
# a numeric non-root UID" was never actually asked. A real node image must not
# run as root. TestCS_Environment FAILS if this is not in effect — a silently
# root run would otherwise read as a pass. dstackprobe.Dockerfile answered the
# same question on Phala first.
#
# CAVEAT for a future GPU re-run: this now applies there too, and a non-root
# process may not be able to reach the driver — which would make a GPU failure
# ambiguous between "no GPU claims" and "wrong UID". The GPU answer is already
# measured (submods.nvidia_gpu.cc_mode: "ON", 2026-08-24), so if you re-run it
# and TestCS_GPU regresses, drop this line for that run before concluding
# anything about the platform.
USER 1000:1000

# -test.timeout=0 because TestCS_ServeAndSignalWindow intentionally outlives
# Go's 10m default while waiting for SIGTERM.
# -test.run TestCS_ so the tee package's ordinary unit tests stay out of the
# findings log.
ENTRYPOINT ["/csprobe", "-test.v", "-test.timeout=0", "-test.run", "TestCS_"]
