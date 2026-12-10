# Releasing

This describes how a change reaches the users of the SDK once it is on
`master`: how a fix gets to the release branches, and how a release is made
with the Release workflow (`.github/workflows/release.yml`).

Which branches are maintained is described in [BRANCHES.md](BRANCHES.md). How
changelog entries are written is described in
[changelog.d/00README.md](changelog.d/00README.md). Security fixes follow
[doc/security_fixes.md](doc/security_fixes.md).

## Getting a fix into a release

A fix is made on `master` first, with its `changelog.d/` entry in the same pull
request; a fix which exists only on a release branch is lost the next time a
minor is cut from `master`.

To backport it, give the pull request the label `backport-to-patched`, before or
after it is merged. Once it is merged, the Backport workflow cherry-picks its
commits with `-x` to every branch BRANCHES.md lists as patched and opens one
pull request per branch, titled `[<branch>] <original title>`. Where a
cherry-pick does not apply, it comments on the original pull request with the
commands to do that backport by hand:

```
git fetch origin
git switch -c fix-busy-spin-5.16 origin/releases/5.16
git cherry-pick -x <commit>...
git push -u origin HEAD
gh pr create --base releases/5.16 --fill
```

A fix which should only reach some of the patched branches is cherry-picked by
hand the same way. Cherry-pick the commits of the pull request in order, not its
merge commit, so the `changelog.d/` entry comes along; the entry is then
released by the patch release and again by the next minor, which is intended.

The Security Label Check fails a pull request into `master` whose entry has a
`### Security` section until it has `backport-to-patched` or `no-backport`.
Merge pull requests into `releases/**` with a merge commit.

## Making a release

Every release is made by the Release workflow, run from `master`; `5.15` and
`5.14` are the exception, see [Known limits](#known-limits).

```
gh workflow run release.yml -f version=5.16.1
```

or in the GitHub UI under Actions, Release, Run workflow. The inputs are
`version` (no leading `v`), `ref` (the branch, tag or full commit id to
release; by default `releases/X.Y`, or `master` if that branch does not exist
yet) and `dry_run`. The workflow checks the request, builds every release asset
with the version compiled in, and then waits for a maintainer to approve the
Publish job in the `release` environment (Review deployments on the run's
page). Publishing creates the release branch if needed, the GitHub release, and
last the tag `v<version>`.

### Pre-release

A pre-release (`5.17.0-rc.0`, also `-alpha.N` and `-beta.N`) needs no
preparation: run the workflow with its version and approve it. Its release notes
are the `changelog.d/` entries present on the released commit. Pre-releases get
no block in `CHANGELOG.md`.

The first pre-release of a minor is made from `master`, and publishing it
creates `releases/X.Y` at the released commit. Later pre-releases of that minor
are made from `releases/X.Y`, so changes for them are backported there.

### Final release

A final release (`5.17.0`, `5.16.1`) starts with a pull request which folds the
`changelog.d/` entries into `CHANGELOG.md`:

```
git fetch origin
git switch -c fold-5.16.1 origin/releases/5.16
python3 build-scripts/changelog.py fold 5.16.1
git commit -m "changelog for 5.16.1"
git push -u origin HEAD
gh pr create --base releases/5.16 --fill
```

`fold` writes the block dated today (UTC; use `--date YYYY-MM-DD` for another
day), removes the entry files and stages both. The pull request goes into
`releases/X.Y`; for a minor with no pre-release, where `releases/X.Y` does not
exist yet, it goes into `master`.

1. Merge the pull request and wait until CI on the resulting commit has passed.
2. Run the workflow with the version. For a minor released from `master`, pass
   the commit of the merged pull request with `-f ref=<full commit id>`, so
   nothing merged after it is released.
3. Approve the Publish job.
4. Approve the Changelog pull request job. It opens a pull request which brings
   the new block to `CHANGELOG.md` on `master`, and for a minor removes the
   entries the release consumed (`changelog.py import`). Review and merge it.
   For a minor released from `master` there is nothing to bring, and it opens
   none. If the job fails, the run's summary lists the commands to do it by
   hand.
5. Update [BRANCHES.md](BRANCHES.md) on `master` by hand: the latest release,
   and for a minor the new branch and the end date of the previous minor. The
   Backport workflow reads the table and fails while a branch is patched until
   "Twelve months after X.Y is released" and X.Y is listed.

### Dry run

`-f dry_run=true` runs everything except publishing: it builds the assets,
creates a draft release with them under the tag `dryrun-<run id>` and deletes
it again. Checks which cannot pass, such as a missing changelog block, are
warnings, and no approval is needed. A dry run also runs every Monday on
`master` with the version `0.0.0-dryrun.<run number>`.

A dry run may use the workflow from any branch, so a change to the release
workflow is tested from its pull request branch before it is merged:

```
gh workflow run release.yml --ref my-branch -f version=5.16.1 -f dry_run=true
```

A real release always uses the workflow on `master`.

### What the workflow refuses

 * A version which is not `X.Y.Z` or `X.Y.Z-rc.N`, `-alpha.N`, `-beta.N`.
 * A real release from a workflow run on any branch but `master`.
 * A commit which is on neither `master` nor a release branch, when the
   workflow runs from `master`, in a dry run too. The builds run the commit's
   code with access to the cache release builds use. To dry run a branch, run
   the workflow from it with `--ref`.
 * A version whose tag exists, or a pre-release of a released version.
 * A patch release (`X.Y.Z`, Z > 0) when `releases/X.Y` does not exist.
 * A commit which is not on `releases/X.Y` (or on `master`, when that branch
   does not exist).
 * A commit whose CI has not run, has not finished, or did not pass, release
   workflow runs not counted. A release ships what CI tested.
 * For a final release, a commit without the version's block in `CHANGELOG.md`
   or with entries left in `changelog.d/`.
 * For a pre-release, a commit without entries in `changelog.d/`, as its
   release notes are made from them.
 * Assets which differ from the expected set, or an existing published release
   for the tag.

If a run fails or the approval is rejected before the release is published, the
draft release is deleted and no tag exists; fix the cause and run the workflow
again. Only if publishing itself fails can the release branch already have been
created, which is harmless: the next run releases from it. A failed Changelog pull request job does not fail the
run, as the release is out by then.

## Known limits

`releases/5.16` still has the workflows and `build-scripts/linux.sh` of 5.16.0.
Before the workflow releases it, it needs those of `master` in a pull request:
its `linux.sh` ignores the version the workflow passes, so the Linux executables
would carry a `0.0.0-branch...` version, and its `build_artifacts.yml` and
`source_release.yml` run on the published release and fail trying to upload
assets which are already there.

### Releases of 5.15 and 5.14

The branches `5.15` and `5.14` predate the workflow and cannot be released by
it. Backports reach them as above, with the entry file added as a new
`changelog.d/` file. A patch release of them, e.g. `5.15.2`, is made by hand:

1. Fold the entries with a `master` checkout's script, in a pull request into
   `5.15`:

   ```
   git switch -c fold-5.15.2 origin/5.15
   python3 <master checkout>/build-scripts/changelog.py --repo . fold 5.15.2
   git commit -m "changelog for 5.15.2"
   git push -u origin HEAD
   gh pr create --base 5.15 --fill
   ```

2. After the merge and green CI, tag the merge commit and push the tag:

   ```
   git tag v5.15.2 <commit>
   git push origin v5.15.2
   ```

   The `release-tag-creation-protection` ruleset only lets its bypass actors
   create `v*` tags, so this is done by one of them.

3. Publish a GitHub release for the tag by hand, not marked as the latest
   release. Publishing starts the branch's own `build_artifacts.yml` and
   `source_release.yml` from the tagged commit; their `Release Assets` jobs
   build and attach that branch's executables and `nabto-embedded-sdk.zip`,
   with the version taken from the tag. Check that the assets arrive.

4. Bring the block to `master` in a pull request, with
   `python3 build-scripts/changelog.py import origin/5.15 5.15.2`, and update
   BRANCHES.md.

## One-time setup

Not done yet. The Release workflow cannot publish, and the Backport workflow
runs with the default token, until an organization or repository admin has done
the following.

**GitHub App.** Create a GitHub App owned by the `nabto` organization, installed
on `nabto-embedded-sdk` only, with the repository permissions Contents: read and
write and Pull requests: read and write, plus Workflows: read and write if it is
also used for backports (backport.yml requests that permission, and the token
request fails without it). Generate a private key.

**Rulesets.** In the organization rulesets `release-branch-creation-protection`
and `release-tag-creation-protection`, add the App as a bypass actor, mode
Always. The workflow creates `releases/X.Y` and the `v*` tags with it. The
people who tag `5.15` and `5.14` releases by hand stay in the tag ruleset's
bypass list.

**Environment `release`.** Create it in the repository settings with:

 * Required reviewers: the maintainers who may approve a release.
 * Deployment branches and tags: selected branches, `master` only.
 * Allow administrators to bypass configured protection rules: off.
 * Environment secrets `RELEASE_APP_ID` (the App ID) and
   `RELEASE_APP_PRIVATE_KEY` (the private key in PEM format).

**Backport token.** backport.yml reads `RELEASE_APP_ID` and
`RELEASE_APP_PRIVATE_KEY` too, but it does not run in the `release` environment,
so it only sees repository and organization secrets. Without them it uses
`GITHUB_TOKEN`: backport pull requests do not start CI until someone pushes to
them, and backports which change `.github/workflows/` are left to a maintainer.
Storing the release App's key as a repository secret removes that, but exposes
it to every workflow run in the repository, so anyone with write access could
use the App to create release branches and tags without approval. Either keep
backport on `GITHUB_TOKEN`, or create a second App without any ruleset bypass,
with Contents, Pull requests and Workflows read and write, and store it in the
repository secrets under the same two names; the environment secrets take
precedence over them in the release jobs.

**Labels.** Create `backport-to-patched` and `no-backport`:

```
gh label create backport-to-patched --description "Backport to every patched release branch after merge"
gh label create no-backport --description "Not to be backported"
```

**Required status checks.** Require these checks, source GitHub Actions, on
`master` and `releases/**`, and enable "Do not require status checks on
creation" so the App can still create `releases/X.Y`:

 * `Check changelog`
 * `build-and-test`
 * `Build (ubuntu-24.04, linux_fetchcontent)`,
   `Build (ubuntu-24.04, linux_vcpkg)`,
   `Build (ubuntu-24.04, linux_vcpkg_dtls_client_only)`,
   `Build (ubuntu-24.04, linux_vcpkg_openssl)`,
   `Build (ubuntu-24.04, linux_vcpkg_openssl_dtls_client_only)`,
   `Build (ubuntu-24.04, linux_vcpkg_sanitize)`,
   `Build (windows-2022, windows_vcpkg_static)`,
   `Build (macos-15, mac_fetchcontent_universal)`
 * `Build (windows-2022, windows_shared_library)`,
   `Build (ubuntu-24.04, linux_shared_library)`,
   `Build (macos-15, mac_arm64_shared_library)`
 * `Build (ubuntu-24.04, werror)`, `Build (ubuntu-24.04, clang_tidy)`,
   `Build (macos-15, werror)`, `Build (windows-2022, windows_werror)`
 * `Build (cmake_fetchcontent)`, `Build (cmake_find_package)`,
   `Build (direct_link_gcc)`, `Build (vcpkg_example)`
 * `Build (0)`, `Build (1)`, `Build (c99)`, `Build (mbedtls library)`
 * `Test Version Override - ubuntu-24.04`,
   `Test Version Override - windows-2022`
 * On `master` only: `Security label`

Leave out the release builds of `build_artifacts.yml` (`Build (windows-2022)`,
`Build (macos-15)`, `build-linux (...)`) and of `source_release.yml`, which are
skipped on pull requests that do not change the release build. A release branch only reports `Check changelog` once it has
`.github/workflows/changelog.yml`, which `releases/5.16` does not have yet.

**Merge settings.** Restrict pull requests into `releases/**` to merge commits,
with a ruleset whose pull request rule allows only the merge method "Merge
commit". Enable "Allow auto-merge" and "Automatically delete head branches" in
the repository settings.
