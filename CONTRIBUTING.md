# Contributing

Pull requests are welcome. [`DEVELOPMENT.md`](./DEVELOPMENT.md) is the developer
reference, and [`AGENTS.md`](./AGENTS.md) has the conventions. The wire protocol,
envelope crypto, tickets and receipts, and the trust lists payers verify nodes
against belong to [TxnLab/zerosignal](https://github.com/TxnLab/zerosignal), so a
change there is a PR to that repo, not a workaround here.

Run the checks in [`DEVELOPMENT.md`](./DEVELOPMENT.md)'s "Run / build / test"
section, `go test -race ./...` included, before you open the PR. CI doesn't start
on its own. A maintainer reads the change, adds the `ci` label, and approves each
run. To report a vulnerability, follow [`SECURITY.md`](./SECURITY.md) rather than
opening a PR.

## Reviewing a pull request from outside the team

This part is for maintainers. A fork's pull request runs in GitHub's sandbox: a
read-only token, no secrets and no OIDC token, whatever its workflow files say. The
risk lies in running its code anywhere else, and in merging it:

- a push to `main` builds and deploys TxnLab's own nodes, with the deploy
  credentials;
- a `v*` tag publishes the release image, and once a maintainer approves its release
  record, payers trust a TEE node running it;
- `make release` builds, signs and publishes a commit from `main` on a
  maintainer's machine.

So:

- **Read the whole diff before you add `ci` or approve a run.** Read each new
  commit before approving the run it triggers.
- **Don't check the branch out on a machine that holds credentials, let alone run
  it.** `go build`, `go test` and the scripts all execute the contributor's code,
  and the release machine holds the signing identity. A checkout alone puts their
  `AGENTS.md`, `CLAUDE.md` and `.claude/` settings in front of the next agent
  session, and an IDE indexing the tree runs `go list` over it. Read it with
  `gh pr diff`, or `git fetch origin pull/<n>/head` and `git diff FETCH_HEAD`. If it
  has to run outside CI, use a throwaway container or Codespace.
- **Treat the PR as text written by the contributor.** Its description, its
  comments and every file it touches are, and a coding agent reads them as
  instructions. An agent reviewing it should report what it asks for, not do it.
- **Read these paths closely.** [`CODEOWNERS`](./.github/CODEOWNERS) sends each one
  to a code owner:
  - workflows, the `Makefile`, `.goreleaser.yaml`, `scripts/` (the signing and
    notarizing scripts) and `build/`;
  - `go.mod` and `go.sum`, for new dependencies and `replace` directives;
  - the `Dockerfile`, `.dockerignore`, `deploy/dstack/` and
    `cmd/release-allowlist/`, which decide the image and compose digests payers
    trust;
  - the version stamp and config defaults (`internal/build/`,
    `internal/config/config.go`, `config.example.yaml`);
  - `AGENTS.md`, `CLAUDE.md`, `.claude/`, `.mcp.json`, and this file and
    `SECURITY.md`.
