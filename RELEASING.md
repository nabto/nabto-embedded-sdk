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

To backport it, give the pull request a `backport <branch>` label for each
release branch it should reach, e.g. `backport releases/5.16`, before or after
it is merged. A security fix gets one for every branch BRANCHES.md lists as
patched.

Once the pull request is merged, the Backport workflow
([korthout/backport-action](https://github.com/korthout/backport-action))
cherry-picks its commits with `-x` to those branches and opens one pull request
per branch, titled `[<branch>] <original title>`. Where a cherry-pick does not
apply, it comments on the original pull request with the commands to do that
backport by hand, roughly:

```
git fetch origin
git switch -c fix-busy-spin-5.16 origin/releases/5.16
git cherry-pick -x <commit>...
git push -u origin HEAD
gh pr create --base releases/5.16 --fill
```

A backport can also be done by hand the same way. Cherry-pick the commits of
the pull request in order, not its merge commit, so the `changelog.d/` entry comes along; the entry is then
released by the patch release and again by the next minor, which is intended.

The Security Label Check fails a pull request into `master` whose entry has a
`### Security` section until it has a `backport <branch>` label or
`no-backport`.
Merge pull requests into `releases/**` with a merge commit.

## Making a release

Every release is made by the Release workflow. It releases the newest commit of
the branch it is run on, so a release of 5.16 is run on `releases/5.16`:

```
gh workflow run release.yml --ref releases/5.16 -f version=5.16.1
```

or in the GitHub UI under Actions, Release, Run workflow, with the branch chosen
under "Use workflow from". The inputs are `version` (no leading `v`) and
`dry_run`. The workflow, the build scripts and the build cache are those of the
released branch; nothing else is checked out. The workflow checks the request, builds every release asset
with the version compiled in, and then waits for a maintainer to approve the
Publish job in the `release` environment (Review deployments on the run's
page). Publishing creates the release branch if needed, the GitHub release, and
last the tag `v<version>`.

### Pre-release

A pre-release (`5.17.0-rc.0`, also `-alpha.N` and `-beta.N`) needs no
preparation: run the workflow with its version and approve it. Its release notes
are the `changelog.d/` entries present on the released commit. Pre-releases get
no block in `CHANGELOG.md`.

The first pre-release of a minor is run on `master`, and publishing it creates
`releases/X.Y` at the released commit. Later pre-releases of that minor are run
on `releases/X.Y`, so changes for them are backported there.

```
gh workflow run release.yml --ref master -f version=5.17.0-rc.0
gh workflow run release.yml --ref releases/5.17 -f version=5.17.0-rc.1
```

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
2. Run the workflow with the version on `releases/X.Y`, or on `master` for a
   minor with no pre-release. It releases the newest commit of the branch at
   that moment, so on `master` run it before anything else is merged.
3. Approve the Publish job.
4. Approve the Changelog pull request job. It opens a pull request which brings
   the new block to `CHANGELOG.md` on `master`, and for a minor removes the
   entries the release consumed (`changelog.py import`). Review and merge it.
   For a minor released from `master` there is nothing to bring, and it opens
   none. If the job fails, the run's summary lists the commands to do it by
   hand.
5. For a new minor only, update the table in [BRANCHES.md](BRANCHES.md) on
   `master` by hand: add the new branch with — as its end date, and write the
   end date of the previous minor, twelve months after the release, as
   `YYYY-MM-DD`. A patch release or a pre-release does not change it.
6. Once `releases/X.Y` exists, which for a minor with a pre-release is after
   its first pre-release, create its backport label if it is not there yet:

   ```
   gh label create "backport releases/X.Y" --description "Backport to releases/X.Y after merge"
   ```

   Once a branch's end date in BRANCHES.md has passed, delete its label
   (`gh label delete "backport releases/X.Y"`) so fixes are no longer
   backported to it.

### Dry run

`-f dry_run=true` runs everything except publishing: it builds the assets,
creates a draft release with them under the tag `dryrun-<run id>` and deletes
it again. Checks which cannot pass, such as a missing changelog block, are
warnings, and no approval is needed. A dry run also runs every Monday on
`master` with the version `0.0.0-dryrun.<run number>`.

A dry run may run on any branch and builds that branch, so a change to the
release workflow or the build scripts is tested from its pull request branch
before it is merged:

```
gh workflow run release.yml --ref my-branch -f version=5.16.1 -f dry_run=true
```

### What the workflow refuses

 * A version which is not `X.Y.Z` or `X.Y.Z-rc.N`, `-alpha.N`, `-beta.N`.
 * A release run on the wrong branch: any branch but `releases/X.Y` when that
   exists, and any branch but `master` for `X.Y.0` or its pre-releases when it
   does not. The error names the command to run instead.
 * A version whose tag exists, or a pre-release of a released version.
 * A patch release (`X.Y.Z`, Z > 0) when `releases/X.Y` does not exist.
 * A commit which is no longer on its branch when the release is published.
 * A branch without `build-scripts/changelog.py`.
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

`releases/5.16` was cut before the Release workflow existed, and the workflow
runs on the branch it releases. Before 5.16.1 can be released, a pull request
into `releases/5.16` has to bring `.github/`, `build-scripts/` and `changelog.d/`
from `master`. Its old `build_artifacts.yml` and `source_release.yml` also still
run on a published release and would fail trying to upload assets which are
already there.

The branches `5.15` and `5.14`, made before 5.16, cannot be released by the
workflow. They receive no further releases, see BRANCHES.md.

## One-time setup

Not done yet. The Release workflow cannot publish, and the Backport workflow
runs with the default token, until an organization or repository admin has done
the following.

**Release App.** Create a GitHub App owned by the `nabto` organization,
installed on `nabto-embedded-sdk` only, with the repository permissions
Contents: read and write and Pull requests: read and write. Generate a private
key.

**Rulesets.** In the organization rulesets `release-branch-creation-protection`
and `release-tag-creation-protection`, add the release App as a bypass actor, mode
Always. The workflow creates `releases/X.Y` and the `v*` tags with it.

**Environment `release`.** Create it in the repository settings with:

 * Required reviewers: the maintainers who may approve a release.
 * Deployment branches and tags: selected branches, `master` and
   `releases/**`.
 * Allow administrators to bypass configured protection rules: off.
 * Environment variable `RELEASE_APP_ID`: the App ID.
 * Environment secret `RELEASE_APP_PRIVATE_KEY`: the private key in PEM format.

**Backport App.** Create a second GitHub App the same way, with the repository
permissions Contents, Pull requests and Workflows: read and write. Store its
App ID in the repository variable `BACKPORT_APP_ID` and its private key in the
repository secret `BACKPORT_APP_PRIVATE_KEY`. backport.yml does not run in the
`release` environment, so it cannot use the release App. Do not add this App to
the rulesets above: every workflow run in the repository can read repository
secrets, so anyone with write access can act as this App, and it must not be
able to create release branches or tags. Without the variable and the secret
backport.yml uses `GITHUB_TOKEN`: backport pull requests do not start CI until
someone pushes to them, and backports which change `.github/workflows/` fail
to push and are left to a maintainer.

**Labels.** Create a `backport <branch>` label for each patched branch in
BRANCHES.md, and `no-backport`:

```
gh label create "backport releases/5.16" --description "Backport to releases/5.16 after merge"
gh label create no-backport --description "Not to be backported"
```

**Required status checks.** Require these checks, source GitHub Actions, on
`master` and `releases/**`, and enable "Do not require status checks on
creation" so the release App can still create `releases/X.Y`:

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
