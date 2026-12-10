# changelog.d

Changelog entries for changes which have not been released yet.

A change which is worth mentioning to users of the SDK adds a file to this
directory in the same PR as the change itself. When a final release is
prepared, the entries are merged into `CHANGELOG.md` and removed from this
directory.

This way the changelog is written while the change is fresh, by the person who
made it, and two branches never conflict over the same lines in `CHANGELOG.md`.

## Writing an entry

Create `changelog.d/<some-descriptive-name>.md`. The name only has to be unique
and is not shown anywhere; name it after the change, e.g.
`fix-32bit-busy-spin.md` or `stream-statistics.md`.

The file contains one or more sections, written exactly as they should appear in
`CHANGELOG.md`:

```markdown
### Bug fixes
 * Fixed a busy spin in the event queue thread on 32 bit platforms. The
   absolute deadline given to `pthread_cond_timedwait` was narrowed to `long`
   before being divided, which on a 32 bit target placed it in 1970.
```

The valid sections are, in the order they appear in a released version:

 * `### Breaking changes` — users have to change their code or their data.
 * `### Added` — new API, new options, new functionality.
 * `### Changed` — changed behaviour, deprecations, dependency upgrades.
 * `### Removed` — removed API or functionality.
 * `### Bug fixes` — fixes.
 * `### Security` — fixes with a security impact.

Sub-bullets are written as ` * * `, like in `CHANGELOG.md`. The order above is
the order of the released block; within an entry file the sections may come in
any order, and the release puts them in this order.

A single entry may use several sections, which is the normal case for a change
that both adds something and breaks something:

```markdown
### Breaking changes
 * The IAM state `fingerprint` field has been replaced by `fingerprints`.

### Added
 * `nm_iam_add_user_fingerprint()` for adding a fingerprint to a user.
```

Write the entry for someone upgrading the SDK: what changed for them, and what
they have to do about it. An entry which only makes sense to us ("refactored
`nc_stream`") is better left out.

## Making a release

How a release is made is described in [RELEASING.md](../RELEASING.md). The
entries are folded into `CHANGELOG.md` by `build-scripts/changelog.py`, in the
pull request which prepares a final release:

```
python3 build-scripts/changelog.py fold 5.16.1
```

`fold` reads every `changelog.d/*.md` except this `00README.md` and builds one
block headed `## [<version>] <YYYY-MM-DD>`. In that block, the sections come in
the order listed above, leaving out the ones nobody wrote; bullets from
different entry files under the same section are concatenated, in filename
order, with their wording unchanged. The block is inserted above the previous
version's `## [...]` heading, and the entry files are removed with `git rm`.

Pre-releases (`5.17.0-rc.0`) are not folded and get no block in `CHANGELOG.md`;
their release notes are the pending entries, as printed by
`python3 build-scripts/changelog.py notes --pending`.

The Changelog workflow runs `python3 build-scripts/changelog.py check` on pull
requests and on pushes to `master` and the release branches. It fails on an
entry file with an unknown, duplicated or empty section or with text outside a
bullet, and on a `CHANGELOG.md` whose version headings are malformed, repeated
or not newest first.

A bugfix which is cherry-picked from `master` to a release branch brings its
entry file along, so it is consumed twice: once on the release branch for the
patch release, and once on `master` for the next minor release. That is
intended — the fix is in both releases, so it belongs in both changelogs.
