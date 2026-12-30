# GitHub Actions credentials for `zs-node`

The tokens this repository's workflows run on: what each one is, why they are not one
token, and how to provision and rotate them.

Release *procedure* lives in [`../../RELEASE.md`](../../RELEASE.md); this file is the
credential reference it points at.

## The credentials

| Secret | Kind | Used by | Reaches |
|---|---|---|---|
| `GITHUB_TOKEN` | automatic, per-job | `release-docker.yml`, `main-image.yml` | GHCR push for this repo's own package. **Not a PAT** — nothing to provision. |
| `RELEASE_ALLOWLIST_CLIENT_ID` | GitHub App client ID (`Iv23…`) | `release-allowlist.yml` | Identifies the app below. Not secret in any real sense; a secret only so it isn't a literal. |
| `RELEASE_ALLOWLIST_APP_PRIVATE_KEY` | GitHub App private key (PEM) | `release-allowlist.yml` | **Write** `TxnLab/zerosignal`, and nothing else. |

Grep for the secret's name to find every use — line numbers are deliberately not cited
here, because nothing checks them and a workflow edit silently turns each one into a
confident pointer at the wrong line.

Nothing here deploys anywhere. `main-image.yml` pushes an image of each `main` commit
that passes the tests to `ghcr.io/txnlab/zs-node:<commit SHA>`, and a deployment that
tracks `main` polls this repository's public Actions API for the newest successful run.
It needs no credential from this repository, and this repository holds none for it.
Dispatching `main-image.yml` on a branch builds a test image of that branch's head the
same way; the poll reads only `main`'s runs, so a test image is deployed by its SHA.

## Where they live: one environment, no repository secrets

This repository is public, and a repository secret is readable by any workflow that
someone with write access runs on any branch. So the two secrets belong to an
environment whose deployment policy names the only refs allowed to use them:

| Environment | Deployment refs | Secrets | Jobs |
|---|---|---|---|
| `release` | tags `v*` | `RELEASE_ALLOWLIST_CLIENT_ID`, `RELEASE_ALLOWLIST_APP_PRIVATE_KEY` | `release-allowlist.yml`: `pull-request` |

A second environment, `trusted-release`, holds no secret and exists for its approval:
[below](#the-trusted-release-environment).

A fork's pull request never reaches them: its workflows run on `pull_request` with no
secrets at all. The tag rulesets let only an admin create a `v*` tag, and
`release-allowlist.yml` refuses a run whose ref is not the tag it publishes, so only code
at an admin-created tag runs where the App key is reachable.

```bash
gh secret set RELEASE_ALLOWLIST_CLIENT_ID --repo TxnLab/zs-node --env release
```

Check that nothing reaches the repository outside that environment; both should print
nothing:

```bash
gh secret list --repo TxnLab/zs-node
gh api repos/TxnLab/zs-node/actions/organization-secrets --jq '.secrets[].name'
```

**What the environment doesn't cover.** `GITHUB_TOKEN` is not a secret and no environment
gates it, so a workflow that someone with write access pushes to any branch can still ask
for `packages: write` and push to `ghcr.io/txnlab/zs-node`, `:latest` included. A TEE payer
is unaffected (it trusts image digests, from the protocol's lists or a release record, not tags), but an operator
who pulls `:latest` runs whatever was pushed last. Write access to this repository is
therefore a publishing right; keep it to the maintainers. Fork pull requests get a
read-only token and cannot push.

**Repository settings this relies on**, none of them in a file: Actions limited to
GitHub-owned actions plus the third-party ones the workflows name, each pinned to a SHA
(`sha_pinning_required`); the default `GITHUB_TOKEN` read-only and unable to approve pull
requests; approval required for every outside contributor's run (not only first-time
ones, since the `ci` label carries over to a returning contributor's later commits); the
`main` and `v*` tag rulesets; secret scanning with push protection; and private
vulnerability reporting, which [`SECURITY.md`](../../SECURITY.md) sends reporters to.

## The `trusted-release` environment

`release-docker.yml`'s *Sign the release record* job runs in it. What that job signs is
what payers accept as a zs-node release, and the signature names this environment, so its
rules decide who can make one:

| Setting (Settings → Environments → `trusted-release`) | Value | Why |
|---|---|---|
| Required reviewers | the maintainers | Otherwise pushing a `v*` tag is enough to make payers trust an image. |
| Allow administrators to bypass | off | An admin who isn't a reviewer could skip the approval. |
| Deployment branches and tags | tags `v*` | Nothing else can ask for an approval. |
| Prevent self-review | off with one maintainer | On, whoever pushed the tag can't approve it, so a release takes two people. |

With one maintainer the approval is a second step by the same person. It stops a tag pushed
by mistake, or by a stolen credential that can only push, from becoming a trusted release. It
doesn't stop someone who controls the maintainer's GitHub account. Turn on *Prevent
self-review* once there are two maintainers.

**Create it before the first tag that uses it.** GitHub creates an environment that a job
names and doesn't find, with none of these rules. The workflow's first job stops the
release when the environment is missing or either of the first two settings is wrong. It
doesn't check the others. Once the settings are right, re-run that job: it reads them
again, so the release needs no new tag.

The environment name is part of what payers check, so renaming it makes them refuse every
later release.

## Why the allowlist credential is an App, and not a PAT

This is the one design decision here worth reading before changing anything.

The allowlist job writes the **payer trust list** into another repository. The
control that makes that safe is a branch ruleset on the base branch requiring a reviewed
pull request. A **fine-grained PAT cannot be contained by that ruleset**, because a PAT
acts as the user who minted it: any bypass granted to repository admins is a bypass the
PAT inherits. GitHub has no "this user but not their token" bypass actor. So a PAT plus a
ruleset is a ruleset that protects the list against everyone *except* the credential it
exists to contain.

A GitHub App is a **separate actor**. Grant bypass to Repository admin and not to the
app, and the two properties hold at once: the admins keep their bypass, and this job can
only ever open a pull request.

Three consequences worth knowing:

- **The token is minted per run**, scoped with `repositories:` to just
  `TxnLab/zerosignal`.
- **It lives ~1 hour** and `actions/create-github-app-token` revokes it in a post step.
- **Apps do not expire.** The PAT this replaced had a one-year maximum and would have
  failed *after* the release image was already public — see "A credential failure here
  lands mid-release" below.

Keep any other credential out of `git config --global` in `release-allowlist.yml`'s
pull-request job: a global `url.insteadOf` would also rewrite the target repo's remote, so
the push would carry that credential beside the App token. No job needs one to compile:
the protocol module `github.com/TxnLab/zerosignal/go` is public.

## The release-allowlist App

### What it does

[`release-allowlist.yml`](../../.github/workflows/release-allowlist.yml) publishes each
release's two TEE trust values into the protocol repository that carries them, because
those values live in a separate git repository with nothing executable spanning it and
this one. It needs write access to a repo the workflow does not run in, which
`GITHUB_TOKEN` cannot give at
any permission level — `GITHUB_TOKEN` is scoped to its own repository, period.

### Why `Contents: read/write` and not just `Pull requests: write`

This is the part that reads wrong at first glance. The job does not merely *open* a pull
request — it first has to **create the branch the pull request points at, inside the
target repo**:

```
# release-allowlist.yml, the "Open the pull request" step
git checkout -b "$branch"          # release/zs-node-<tag>
git commit -am "tee: trust zs-node ${TAG}"
git push --force origin "$branch"
```

In GitHub's fine-grained permission model, refs, commits, and file contents all sit under
**Contents**. Creating a ref in `TxnLab/zerosignal` is a Contents write there regardless
of what you later do with it. `Pull requests: write` authorizes only the pull-request
*object* — opening it, editing its body — against a head branch that already exists.
Neither permission implies the other, so both are listed and both are load-bearing:

- `Contents: read/write` → the `Checkout ${{ matrix.repo }}` step (read) and the `git push`
  in "Open the pull request" (write)
- `Pull requests: read/write` → `gh pr list` (read) and `gh pr create` / `gh pr edit`
  (write), all in "Open the pull request"

Drop Contents to read-only and the job dies at the push with a 403, before `gh` ever runs.

The alternative that avoids Contents write on the target is pushing to a **fork** and
opening a cross-fork PR — that needs a bot account owning a fork and gives a worse
review surface for a value payers' trust decisions depend on. The branch-in-repo shape is
the deliberate trade. It stays bounded by the token's repository list, and by the targets'
own rulesets: the bot pushes `release/zs-node-<tag>`, never to a protected branch.

### Provision

**1. Create the App**, at <https://github.com/organizations/TxnLab/settings/apps/new>.
It must be **org-owned**, not personal — the targets are org repos.

| Field | Value |
|---|---|
| Name | `zs-node release allowlist` |
| Homepage URL | this repo's URL; unused, but required |
| Webhook | **uncheck Active.** It never receives events. |
| Repository permissions | `Contents: Read and write`, `Pull requests: Read and write`. `Metadata: Read-only` is added automatically and is required — leave it. |
| Organization permissions | none |
| Account permissions | none |
| Where can this be installed | Only on this account |

Why `Contents: Read and write` rather than just `Pull requests` is the section above this
one — the job creates a branch, and a ref is Contents.

**2. Generate a private key** on the App's settings page → *Private keys* → *Generate a
private key*. A `.pem` downloads; it is shown once.

**3. Install it on exactly one repository.** App settings → *Install App* → `TxnLab` →
**Only select repositories** → `TxnLab/zerosignal`. It was once installed on
`TxnLab/hayai-client` and `TxnLab/hayai-proxy`, which carried their own copies of the
lists; neither does now, so remove it from both.

**Do not install it on `TxnLab/zs-node`.** The workflow checks itself out with the
automatic `GITHUB_TOKEN` and reads the public `TxnLab/zerosignal` module with no credential;
this app has no business in either, and installing it there would give a credential minted for the
consumers write access to the repo that mints it.

**4. Store both values** as secrets of the **`release` environment** on `TxnLab/zs-node`,
never as repository secrets (see "Where they live" above). The pull-request job declares
`environment: release` and reads them from there:

```bash
gh secret set RELEASE_ALLOWLIST_CLIENT_ID --repo TxnLab/zs-node --env release       # the App's Client ID, not its numeric App ID
gh secret set RELEASE_ALLOWLIST_APP_PRIVATE_KEY --repo TxnLab/zs-node --env release < ~/Downloads/*.pem
shred -u ~/Downloads/*.pem   # or rm; it is regenerable, and a spare copy is a spare key
```

Pipe the key rather than passing `--body`, so it never lands in shell history. The PEM is
multi-line; `gh secret set` reading stdin handles that, a `--body` argument does not.

### Branch protection: the other half

The App is only half the control — it buys nothing until the base branch requires a
reviewed pull request. On `TxnLab/zerosignal`, under *Settings → Rules → Rulesets →
New branch ruleset*:

| Field | Value |
|---|---|
| Name | `release-allowlist base` |
| Enforcement | Active |
| Target branches | the workflow's `BASE_BRANCH` (`main`; selecting "Default branch" covers it) |
| Rules | **Require a pull request before merging**, 1 approval |
| Bypass list | **Repository admin**. **Never add the App.** |

That bypass list is the whole reason this is an App. Adding the App to it, or reverting
to a PAT, silently restores the state where the credential that writes the payer trust
list is exempt from the review that is supposed to gate it — with every test still green
and nothing in the consumer able to detect it.

### Verify — before a release depends on it

The `workflow_dispatch` trigger exists for exactly this, and is why the allowlist is a
separate workflow file rather than a job inside the tag-only release workflow. `dry_run`
defaults to `true` on that path.

```bash
gh workflow run release-allowlist.yml --repo TxnLab/zs-node --ref <tag> \
  -f tag=<the same tag> \
  -f image_digest=<that tag's published index digest> \
  -f dry_run=true
gh run watch --repo TxnLab/zs-node
```

Dispatch it **on the tag** (`--ref <tag>`): the `release` environment admits `v*` tags only,
so a run started from a branch stops at the pull-request job. Both checkouts pin to
`inputs.tag`, so the tag must already carry this tooling and its image must already be
on GHCR — see the note in `../../RELEASE.md`. This repository's older tags name README-only
commits from before the source was published here, so only a tag cut from the source
works. Before the first such tag exists, rehearse locally with `cmd/release-allowlist`
against a clone of zerosignal; that covers everything here except the token itself.

`workflow_dispatch` also requires this file to be on `TxnLab/zs-node`'s **default
branch** — GitHub does not offer the trigger otherwise. The `workflow_call` path
(tag push, via `release-docker.yml`) has no such requirement.

The token test is the **`Mint a scoped token for TxnLab/zerosignal`** step, which runs on
a dry run too. A personal resource owner, a missing repo in the list, and an unapproved
pending installation all fail there,
distinguishably from a logic failure later in the job. The job summary should then report
either a dry-run diff or `already current` — with already-trusted values, `changed=false`
is the expected result and is guaranteed not to open a pull request.

**A dry run does not exercise the Pull requests permission** — it gates the push, and
`gh pr create` never runs. Confirm that half on the first real release, where the failure
mode is loud and cheap (see below).

Re-running the command above with `dry_run=false` will **not** confirm it either, and the
reason is worth knowing rather than rediscovering: those values are already trusted, so
the job reports `changed=false` and opens no pull request. There is deliberately
no dispatch that both writes something and is safe to throw away — `tag` is pinned to a
real tag, so the only way to produce a genuine diff is a tag whose values are not yet in
the lists, i.e. an actual prerelease. Cut one rather than reaching for a fabricated digest:
the registry cross-check refuses it, and the whole point of the pinning is that a value
labelled with a tag it was not built from can never reach a payer's trust list.

### A credential failure here lands mid-release

**App private keys do not expire**, which is one of the reasons this is an App — the PAT
it replaced had a one-year maximum, and the failure would have arrived on the calendar's
schedule rather than anyone's.

What can still fail: a revoked key, the App uninstalled from a target repo, or a
permission narrowed. Any of those fail the allowlist job **after the image is already
public** — `allowlist` `needs: docker`, deliberately, because the image digest is half of
what it publishes. Nothing is lost and nothing is half-done; the manual fallback in
[`../../RELEASE.md`](../../RELEASE.md#tee-release-allowlists) publishes the two values by
hand.

Rotating a key is: generate a new one on the App's settings page, `gh secret set` it,
then delete the old key. No workflow edit — the workflow names the secrets, never their
values. Deleting the old key first breaks releases until the new one is stored.

### Blast radius

Worth stating plainly, because "a credential that can commit to the payer trust list"
deserves it.

If the App's private key leaks, the holder can push branches and open pull requests in
`zerosignal`. What they can do beyond that depends entirely on whether the base-branch
ruleset covers the branch the workflow is currently targeting:

- **Covered, with at least 1 required approval**: they cannot merge, and cannot push the
  base branch. The trust lists reach payers only through a reviewed merge plus a protocol
  release and pin bumps. Nothing in the TEE verification path is fetched at runtime
  ([`SPEC.md`](https://github.com/TxnLab/zerosignal/blob/main/SPEC.md) §3e rejects a served list for exactly that reason), so the key
  cannot change who a payer trusts without a human approving the diff.
- **Covered, with 0 required approvals**: they cannot push the base branch, but they can
  merge their own pull request once the required checks pass. Only the release and pin
  bumps stand between that merge and a payer.
- **Not covered**: `Contents: write` is `Contents: write`. The holder can push that branch
  directly and self-merge, and the human review this design rests on does not exist.

**Last checked 2026-10-11.** The App (`zs-node-release-allowlist`) holds
`contents: write`, `pull_requests: write`, `metadata: read` and no events, on selected
repositories; its installation was narrowed to `TxnLab/zerosignal` that day. `zerosignal`'s
`main` ruleset requires **1** approving review, and its only bypass actor is Repository
admin, in pull-request mode, so the App is in the first case above.

**The ruleset targets `~DEFAULT_BRANCH`, i.e. `main`, which is `BASE_BRANCH` in
`release-allowlist.yml`** — so the branch this automation writes to is covered. If `BASE_BRANCH` ever becomes something that is NOT the default branch, add it
to the ruleset's target list, which costs the humans nothing since admins bypass; until
then the App can land a trust value on that branch unreviewed.

The ruleset is not the only bound. The App is installed on that one repo only, so nothing
else in the org is reachable. It holds no `workflows: write`, so GitHub refuses any change
under `.github/workflows/` — it cannot edit CI to escalate. And it is the author of the
pull requests it opens, so it cannot approve them; once the ruleset requires an approval,
`pull_requests: write` does not get it past that rule.

Verify any of this rather than trusting the date:

```bash
gh api repos/TxnLab/zerosignal/rulesets --jq '.[]|{name,target,enforcement}'
gh api repos/TxnLab/zerosignal/rulesets/<id> --jq '{c:.conditions.ref_name.include,r:[.rules[].type],b:[.bypass_actors[]?.actor_type]}'
```

`go/attest/releases.go` in `zerosignal` states the requirement. If either changes,
update both — nothing detects it.
