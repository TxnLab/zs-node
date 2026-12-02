# syntax = docker/dockerfile:1-experimental@sha256:600e5c62eedff338b3f7a0850beb7c05866e0ef27b2d2e8c02aa468e78496ff5

# THE FRONTEND IS PINNED BY DIGEST for the same reason as the base image below:
# it turns this file into the build graph, so a re-pointed tag could change the
# image digest from identical source. The digest is what `1-experimental`
# resolved to on 2026-12-02 (frontend 1.2.1), so pinning it changes nothing
# today. Refresh it deliberately, as a reviewable commit.

# --platform=$BUILDPLATFORM pins the builder to the NATIVE runner arch so the Go
# toolchain runs un-emulated and cross-compiles to the target (see the build RUN
# below) — fast multi-arch. BUILDPLATFORM/TARGETOS/TARGETARCH are auto-provided
# by BuildKit.
#
# PINNED BY DIGEST, NOT TAG — this is load-bearing for reproducible builds, and
# it fixes TWO inputs at once. Do not "helpfully" restore the floating
# `golang:1.27-alpine` tag:
#
#  1. The compiler. The tag drifts across Go patch releases (it ships go1.27.4
#     while go.mod's directive reads only 1.27.0, which any 1.27.x satisfies), and
#     a different compiler yields a different binary from identical source.
#  2. The CA bundle. ca-certificates.crt is copied into the final scratch image
#     below, so it is part of the published image digest — meaning an upstream
#     alpine ca-certificates package update would change the image digest, and
#     therefore the attested TEE measurement, with NO source change at all.
#     The pin fixes the file's bytes; the touch below fixes its mtime.
#
# Refresh deliberately (`docker buildx imagetools inspect golang:1.27-alpine`),
# as a reviewable commit — never implicitly at build time.
# golang:1.27-alpine as of 2026-11-10 (go1.27.4, alpine 3.24.4). The digest is
# the multi-arch INDEX, not a per-platform manifest — $BUILDPLATFORM has to
# resolve against it on whichever arch the runner is.
FROM --platform=$BUILDPLATFORM golang@sha256:eb61c3873c97416fff0116553fff65d67a3549f72e11d9758849a689cdd8b523 AS builder
RUN apk --no-cache add ca-certificates git

# PIN THE CA BUNDLE'S MTIME, or the image digest depends on the builder's arch.
# The final stage copies this file, and COPY keeps its mtime. rewrite-timestamp
# (release-docker.yml) clamps only timestamps LATER than SOURCE_DATE_EPOCH, so
# the base image's older mtime survives into the layer, and that mtime differs
# between the amd64 and arm64 variants of the pinned image. Since this stage
# runs on $BUILDPLATFORM, rebuilding a release with an arm64 BuildKit produced
# a different image digest from the amd64 release runner, from identical
# source. Epoch 0 is the same on every builder.
RUN touch -d @0 /etc/ssl/certs/ca-certificates.crt

# GOTOOLCHAIN=local forbids Go from downloading and switching to a newer
# toolchain than the one baked into the image. Without it the `go` directive in
# go.mod (or a `toolchain` line) can silently pull a different compiler at build
# time, which would defeat the digest pin above — the pinned image would no
# longer determine the binary.
ENV GOTOOLCHAIN=local
WORKDIR /go/src/app

# Module manifest first so `go mod download` is cached independently of
# source changes. Combined with the BuildKit cache mount below, repeat
# builds skip the network entirely when go.mod/go.sum are unchanged.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . ./

# Cross-compiled pure-Go build:
#   - modernc.org/sqlite is the SQL driver — pure Go, no CGO needed.
#   - All crypto comes from filippo.io/age + golang.org/x/crypto.
# CGO_ENABLED=0 keeps us on the static path so we can ship `FROM scratch`, and
# lets the native builder cross-compile to $TARGETOS/$TARGETARCH — so one
# `docker buildx --platform linux/amd64,linux/arm64` build yields a correct
# per-arch binary in each image (main-image.yml's amd64-only build is unaffected:
# it resolves to linux/amd64 = native). -trimpath strips local paths; -s -w drops
# symbol tables for a smaller image.
# VERSION/COMMIT are ldflags-stamped into internal/build when passed (release
# images then report the real vX.Y.Z); unset — main-image.yml's commit images —
# leaves build.Version empty and the image reports "dev" in that position. The
# commit tail comes from internal/version either way, not as a fallback, and
# that VCS path needs .git in the context, which the `COPY . ./` above ensures.
ARG TARGETOS
ARG TARGETARCH
ARG VERSION
ARG COMMIT
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    env CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -v -trimpath \
      -ldflags "-s -w -X github.com/TxnLab/zs-node/internal/build.Version=${VERSION} -X github.com/TxnLab/zs-node/internal/build.Commit=${COMMIT}" \
      -o /out/zs-node .

FROM scratch

# Default listen port from internal/config.defaults(); operators must
# override NODE_SERVER_LISTEN to 0.0.0.0:9090 (or similar) at runtime —
# the default 127.0.0.1:9090 is only reachable from inside the
# container's loopback.
EXPOSE 9090

WORKDIR /app

# CA bundle so HTTPS calls to algod/CoinGecko/upstream LLMs verify.
# Timezone data is embedded in the binary via `import _ "time/tzdata"` in
# main.go (zs_get_time is the only consumer), so no zoneinfo copy here.
#
# This file is a NON-SOURCE INPUT to the published image: its bytes come from
# the builder's alpine package state, not from this repo. The digest pin on the
# builder base fixes its bytes and the builder's touch fixes its mtime — see
# both comments above.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/zs-node /app/zs-node

ENTRYPOINT ["/app/zs-node"]
