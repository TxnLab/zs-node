GO      ?= go
OUT_DIR ?= out

GOOS        ?= linux
GOARCH      ?= amd64
CGO_ENABLED := 0

LDFLAGS     := -s -w
BUILD_FLAGS := -trimpath -ldflags "$(LDFLAGS)"

GOBUILD_ENV := CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=$(GOARCH)

# Version metadata — used by `release-notes` (the heading) and stamped into
# release binaries by goreleaser (see .goreleaser.yaml ldflags). The native
# `zs-node` target below deliberately does NOT stamp it, so a dev binary reports
# "dev" where a release reports its tag. The commit tail after the "+" is the
# same either way: it comes from the toolchain's VCS metadata on every build
# path, not from a fallback. (`go run .` is the exception — -buildvcs defaults
# to auto and does not stamp, so use `go run -buildvcs=true .` to get a commit.)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Release archives build on the newest patch of go.mod's Go minor, not on
# whatever Go the releaser has installed: go.mod's directive is only a minimum.
# scripts/release-toolchain.sh resolves it, and goreleaser runs under that
# GOTOOLCHAIN. The Docker image is the exception: its builder is pinned by
# digest (see Dockerfile).
GO_MINOR := $(shell awk '/^go /{sub(/\r$$/, ""); split($$2, v, "."); print v[1] "." v[2]}' go.mod)

# Release-notes drafting + publishing (mirrors zs-proxy). Commit subjects are
# written for developers, so goreleaser's auto-changelog is disabled; a curated
# RELEASE_NOTES.md becomes the public release body via `gh release edit`. RELEASE_REPO mirrors
# .goreleaser.yaml's release.github target (the public repo the release lives in).
RELEASE_NOTES ?= RELEASE_NOTES.md
RELEASE_REPO  ?= txnlab/zs-node

# `make release-notes` drafts the notes with a model instead of an awk one-liner.
# RELEASE_NOTES_URL must point at a RUNNING zs-proxy (`zs-proxy proxy start`) — the
# drafting call is a real, billed chat completion against your own wallet, so it needs
# a funded wallet and an operator serving the model. PRODUCT is derived from
# RELEASE_REPO so the prompt names the right binary and audience.
RELEASE_NOTES_MODEL ?= grok-4.7
RELEASE_NOTES_URL   ?= http://127.0.0.1:9376/v1
PRODUCT             ?= $(notdir $(RELEASE_REPO))

# macOS code-signing + notarization (release only; reuses the shared zerosignal
# Developer ID cert + notarytool profile — same brand identities as zs-proxy, not
# renamed). MACOS_SIGN_IDENTITY is read by the goreleaser universal-binary sign
# hook (see .goreleaser.yaml); unset = unsigned (sign-macos.sh no-ops, so plain
# `make release-snapshot` still works). NOTARY_PROFILE is the notarytool keychain
# profile; ARTIFACT defaults to goreleaser's universal darwin archive.
# Exported (not just assigned) so BOTH `MACOS_SIGN_IDENTITY=… make release` and
# `make release MACOS_SIGN_IDENTITY=…` reach goreleaser's sign sub-process, which
# reads it from the environment — a plain (unexported) make-var would silently
# no-op and ship an UNSIGNED release. SIGN_NO_TIMESTAMP (dev/self-signed only)
# rides along for the same reason.
export MACOS_SIGN_IDENTITY ?=
export SIGN_NO_TIMESTAMP
NOTARY_PROFILE      ?= zerosignal-notary
ARTIFACT            ?= $(wildcard dist/zs-node_*_darwin_all.tar.gz)

.PHONY: build zs-node llamastub clean test-scale \
        release-check release-snapshot release-notes release \
        dev-cert notary-setup notarize

build: zs-node llamastub

# Build-tag-gated scale/load tests (memory + contention at high cardinality).
# NOT part of the normal `go test ./...` / CI flow — those run untagged and skip
# every `//go:build scale` file. Tune via env: SCALE_N, SCALE_NODES,
# SCALE_WORKERS.
#   make test-scale                         # modest defaults
#   SCALE_N=1000000 make test-scale         # 1M distinct payers/IPs
#   SCALE_NODES=1000 make test-scale        # full 1K-node mesh
test-scale:
	$(GO) test -tags=scale -run Scale -bench Scale -benchtime 100000x ./... -count 1 -timeout 30m -v

zs-node: | $(OUT_DIR)
	$(GOBUILD_ENV) $(GO) build $(BUILD_FLAGS) -o $(OUT_DIR)/zs-node .

llamastub: | $(OUT_DIR)
	$(GOBUILD_ENV) $(GO) build $(BUILD_FLAGS) -o $(OUT_DIR)/llamastub ./internal/llm/testhelper/llamastub

release-check:
	goreleaser check

# Full cross-platform release dry-run (linux/darwin/windows × amd64/arm64).
# Pure-Go (CGO_ENABLED=0), so this runs on ANY host — no macOS/CGO requirement
# like zs-proxy's. macOS signing will add a universal-binary post-hook. Needs the
# network: go.dev for the toolchain version, then the toolchain download.
release-snapshot:
	@tc="$$(./scripts/release-toolchain.sh $(GO_MINOR))" || exit 1; \
	echo ">> building with $$tc"; \
	GOTOOLCHAIN="$$tc" goreleaser release --snapshot --clean

# Draft RELEASE_NOTES.md from the commits since the previous tag. Feeds each commit's
# FULL message body to a model on a running zs-proxy and asks for PUBLIC, user-facing
# notes: a curated summary (Breaking changes / Highlights / Improvements / Fixes /
# Upgrade notes) sized to the Discord embed's 60-line / 3800-byte budget, then a
# `### Details` narrative explaining what the release is about. No leading version
# heading — the GitHub release title and the Discord message_template carry it.
# The tool never sends commit hashes, author names, or file paths, and the prompt
# forbids emitting internals — but it is still a model, so
# this is a DRAFT. REVIEW/EDIT before `make release` (the body is published publicly).
# A failed call leaves an existing RELEASE_NOTES.md untouched; the result is leak-scanned.
# NOTE: no $(GOBUILD_ENV) prefix — GOOS/GOARCH above are for the release build and
# would cross-compile this host tool to linux/amd64.
#   make release-notes                                     # grok-4.7, local proxy
#   make release-notes RELEASE_NOTES_MODEL=claude-opus-5   # a different model
#   make release-notes ARGS=-dry-run                       # print the prompt, no spend
#   make release-notes ARGS=-offline                       # deterministic buckets, no model
#   make release-notes ARGS="-from v0.9.0"                 # override the range
release-notes:
	$(GO) run github.com/TxnLab/zerosignal/go/cmd/releasenotes \
	  -product $(PRODUCT) \
	  -url $(RELEASE_NOTES_URL) \
	  -model $(RELEASE_NOTES_MODEL) \
	  -out $(RELEASE_NOTES) $(ARGS)

# Real cross-platform release (run on a pushed tag with MACOS_SIGN_IDENTITY set to
# the Developer ID): goreleaser builds, signs the darwin universal binary via the
# sign hook, and publishes to the PUBLIC txnlab/zs-node repo (draft: false); then
# we set the release body from RELEASE_NOTES.md (changelog.disable makes goreleaser
# ignore --release-notes, so we use `gh release edit`; no RELEASE_NOTES.md → empty
# body, no leak) and notarize the signed darwin binary. The darwin archive is
# unstapled, so Gatekeeper checks notarization online — self-healing once Apple
# approves the cdhash.
#   MACOS_SIGN_IDENTITY="Developer ID Application: …" make release
# goreleaser releases the commit checked out here, and a tag can sit on any
# commit, such as a branch's pre-squash commit, so release only what landed on
# main. release-docker.yml refuses the same tag for the image.
release:
	@git fetch -q origin main && git merge-base --is-ancestor HEAD origin/main || { \
	  echo "make release: HEAD $$(git rev-parse --short HEAD) is not on origin/main; tag the commit as it landed there" >&2; exit 1; }
	@tc="$$(./scripts/release-toolchain.sh $(GO_MINOR))" || exit 1; \
	echo ">> building with $$tc"; \
	if [ -f .env.release ]; then set -a; . ./.env.release; set +a; echo ">> loaded .env.release (repo-local release env)"; fi; \
	notes="$$(awk '/^### Details/{exit} {print}' $(RELEASE_NOTES) 2>/dev/null | head -c 3800 || true)"; \
	if [ -n "$$DISCORD_WEBHOOK_ID" ] && [ -n "$$DISCORD_WEBHOOK_TOKEN" ]; then \
	  ann_skip=false; echo ">> Discord announce ON (shared #releases channel)"; \
	else \
	  ann_skip=true;  echo ">> Discord announce OFF — set DISCORD_WEBHOOK_ID + DISCORD_WEBHOOK_TOKEN to enable"; \
	fi; \
	ZS_ANNOUNCE_SKIP="$$ann_skip" ZS_RELEASE_NOTES="$$notes" GOTOOLCHAIN="$$tc" \
	  GITHUB_TOKEN="$$(gh auth token)" goreleaser release --clean
	@tag=$$(git describe --tags --abbrev=0 --match 'v*'); \
	if [ -f "$(RELEASE_NOTES)" ]; then \
	  echo ">> setting $(RELEASE_REPO) $$tag release body from $(RELEASE_NOTES)"; \
	  gh release edit "$$tag" --repo "$(RELEASE_REPO)" --notes-file "$(RELEASE_NOTES)"; \
	else \
	  echo ">> no $(RELEASE_NOTES) — leaving $$tag release body empty (no leak)"; \
	fi
	$(MAKE) notarize

# Create a self-signed code-signing identity for LOCAL signed builds (macOS), then
# exercise the pipeline with:
#   MACOS_SIGN_IDENTITY="zerosignal Local Dev" SIGN_NO_TIMESTAMP=1 make release-snapshot
dev-cert:
	./scripts/dev-cert-macos.sh

# One-time: store notarytool credentials as a keychain profile (shared with
# zs-proxy — skip if it already exists). Omits --password so notarytool prompts
# interactively (keeps the app-specific password out of shell history). Needs an
# app-specific password from appleid.apple.com.
#   make notary-setup APPLE_ID=you@example.com TEAM_ID=TEAMID
notary-setup:
	xcrun notarytool store-credentials $(NOTARY_PROFILE) \
	  --apple-id $(APPLE_ID) --team-id $(TEAM_ID)

# Notarize + staple (best-effort) a built artifact (defaults to the darwin
# universal archive). `$(MAKE) notarize` in `release` re-evaluates ARTIFACT after
# dist/ is populated.
notarize:
	NOTARY_PROFILE=$(NOTARY_PROFILE) ./scripts/notarize-macos.sh $(ARTIFACT)

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

clean:
	rm -rf $(OUT_DIR) dist
