# Releasing

This describes how a change reaches the users of the SDK once it is on
`master`: which release branches are owed a bugfix, and how a release is made.

Which branches are maintained is described in [BRANCHES.md](BRANCHES.md). How
changelog entries are written and how a release assembles them into
`CHANGELOG.md` is described in
[changelog.d/00README.md](changelog.d/00README.md).

## Getting a fix into a release

A fix is made on `master` first, with its `changelog.d/` entry in the same pull
request; a fix which exists only on a release branch is lost the next time a
minor is cut from `master`.

Once the fix is on `master`, look up in [BRANCHES.md](BRANCHES.md) which release
branches still receive patches and cherry-pick the fix to each of them. A fix
with a security impact goes to every branch listed as patched; other fixes go to
the branches where they matter.

Release branches are named `releases/<major>.<minor>`, e.g. `releases/5.16`.
The repository rulesets protect `releases/**`: such a branch cannot be force
pushed, deleted or pushed to directly, so every change reaches it through a
reviewed pull request. Branches made before 5.16 (`5.15`, `5.14`, ...) keep
their old names and are not covered by the rulesets.

```
git checkout releases/5.16 && git pull
git checkout -b fix-busy-spin-5.16
git cherry-pick -x <first commit of the pull request>^..<last commit>
```

Cherry-pick every commit of the pull request, in order, not its merge commit; a
pull request may carry the fix and its changelog entry in separate commits, and
the release branch needs both. Use `-x` so each new commit records where it
came from. Open a pull request from that branch into the release branch.

The cherry-pick brings the `changelog.d/` entry file with it, so the same entry
is consumed twice: once for the patch release on the release branch, and once
for the next minor release on `master`. That is intended, see
[changelog.d/00README.md](changelog.d/00README.md).

The fix reaches users when the release branch is released, see
[Making a release](#making-a-release).

## Making a release

A patch release such as `5.16.1` is made on the existing release branch. A minor
release such as `5.16.0` starts by cutting the release branch from `master`:

```
git checkout master && git pull
git checkout -b releases/5.16
git push -u origin releases/5.16
```

From here the two are the same procedure. `5.16.1` is used as the example.

**1. Make the rc branch.** All release preparation happens on a branch named
after the version being released:

```
git checkout releases/5.16 && git pull
git checkout -b 5.16.1-rc
```

**2. Update the changelog.** Fold the `changelog.d/` entries into
`CHANGELOG.md` and remove the entry files, following the steps in
[changelog.d/00README.md](changelog.d/00README.md). Commit the assembled
changelog and the removals together as `changelog for 5.16.1`.

**3. Let CI pass.** Push the rc branch. Every workflow in `.github/workflows/`
runs on any push, so the rc branch is built and tested exactly as the release
will be. Do not tag before it is green.

**4. Tag.** The tag goes on the tip of the rc branch:

```
git tag v5.16.1
git push origin v5.16.1
```

The `v` prefix is required: `cmake-scripts/nabto_version.cmake` strips the first
character of the tag to form the version number. The version is derived from the
tag alone, so nothing in the source has to be bumped - but a build only picks up
the release version if the working tree is clean and `HEAD` is exactly on the
tag, otherwise the version falls back to `0.0.0-branch...`.

Tags of the form `v5.16.0-rc.0` are published pre-releases and unrelated to
the rc branch, which is only release preparation. A pre-release follows the same
steps, with the changelog block headed by the pre-release version, e.g.
`## [5.16.0-rc.0] 2026-12-09`, and steps 1-6 only: the entries it consumed stay
on `master` until the final release. Entries added to the release branch after a
pre-release are folded into the same block, and the final release renames the
block to `## [5.16.0] <date>`.

**5. Publish the GitHub release.** Create a release for the tag on GitHub. This
is what produces the artifacts: the upload jobs in `source_release.yml` and
`build_artifacts.yml` only run for a published release, so pushing the tag on
its own attaches neither `nabto-embedded-sdk.zip` nor the application binaries.

**6. Merge back into the release branch.** Open a pull request from `5.16.1-rc`
into `releases/5.16`. The rc branch exists so that anything committed only for the
release can be dropped before it reaches the release branch; this SDK does not
alter files for a release, so the rc branch is merged as it is. If a release
ever does need something removed, branch `mergeback/v5.16.1` off the rc branch,
remove it there and open the pull request from that branch instead.

Merge with a merge commit or a fast-forward. Squashing or rebasing rewrites the
tagged commit and leaves `v5.16.1` pointing at a commit which is not on the
release branch.

**7. Finish up on `master`.** Open a pull request against `master` which
brings the new version's block into `master`'s `CHANGELOG.md`, so that `master`
always lists every released version. Insert the block verbatim, in version
order: a minor release and a patch of the newest minor go at the top, a patch of
an older minor goes directly above that minor's previous release.

For a minor release, the same pull request removes every entry file the release
consumed - they were released from the new branch, and if they stay on `master`
the next minor lists them a second time. This includes the entries of bugfixes
which were cherry-picked to an older release branch: such an entry is consumed
twice, by the patch release and by this minor, as described in
[changelog.d/00README.md](changelog.d/00README.md), and it is done after the
minor. A patch release removes nothing from `master`; the entry of a
cherry-picked fix stays there until the next minor consumes it.

Finally update the table in [BRANCHES.md](BRANCHES.md) with the new latest
release, and for a minor release with the new branch and the date the previous
minor is patched until.
