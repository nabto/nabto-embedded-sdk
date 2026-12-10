# Security fixes

How maintainers handle a vulnerability, from report to release. How to report
one, and what a reporter can expect, is in Nabto's
[security policy](https://github.com/nabto/nabto-embedded-sdk/security/policy),
which is the same for all Nabto repositories. The general release procedure is
in [RELEASING.md](../RELEASING.md) and the supported branches are in
[BRANCHES.md](../BRANCHES.md).

The branches owed a security fix are printed by

```
python3 build-scripts/backport.py branches
```

which reads the table in `BRANCHES.md` and leaves out branches past their end
date. An end date is written as `YYYY-MM-DD`, and — stands for no end date
yet; the script fails on anything else.

## Triage

Decide first whether the fix can be developed in public.

 * **Embargoed**: remotely reachable memory-safety bugs (overflows, use after
   free, out of bounds reads, ... reachable from a client, the basestation or
   the network), and bypasses of authentication or authorization (pairing, IAM,
   fingerprint checks). Developed privately as described below and disclosed
   with releases for every patched branch at once.
 * **Public**: hardening, defence in depth, issues which need local access to
   the device or a misbehaving platform integration, and anything already
   public. Developed as a normal pull request on `master` with a
   `### Security` changelog entry, then backported with the
   `backport-to-patched` label, see [Backporting public
   fixes](#backporting-public-fixes).

When in doubt, embargo; a fix can always be made public later.

Reports through GitHub private vulnerability reporting arrive as draft
security advisories on the repository. Reports that arrive elsewhere get a draft
advisory created for them (Security, Advisories, New draft security advisory),
so that every embargoed fix has one.

## Embargoed fixes

### Why a private mirror

GitHub offers a temporary private fork per advisory, but CI does not run there:
"integrations, including CI, cannot access temporary private forks" and "status
checks do not run on pull requests in temporary private forks" ([GitHub
docs](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/collaborating-in-a-temporary-private-fork-to-resolve-a-repository-security-vulnerability)).
Such a fork also takes only one pull request into its main branch, so it cannot
hold a fix for each release branch. A C SDK fix which has not been through the
sanitizer, platform and old-compiler builds is not ready to release, so
embargoed work happens in a private mirror repository,
`nabto/nabto-embedded-sdk-security` (the name is a placeholder until the
mirror exists), which runs the same workflows.

### Setting up the mirror (once, by an org admin)

1. Create `nabto/nabto-embedded-sdk-security` as a **private** repository, empty
   (no README, licence or .gitignore). It is a plain repository, not a fork: a
   fork of a public repository cannot be private.
2. Give access only to the maintainers who handle security fixes.
3. Enable Actions, and add the variables and secrets the workflows use
   (currently the variable `BACKPORT_APP_ID` and the secret
   `BACKPORT_APP_PRIVATE_KEY`, if set in the public repository). Actions minutes are billed for private repositories.
4. Seed it with the branches and tags of the public repository:

   ```
   git clone https://github.com/nabto/nabto-embedded-sdk.git nabto-embedded-sdk-security
   cd nabto-embedded-sdk-security
   git remote add security git@github.com:nabto/nabto-embedded-sdk-security.git
   ```

   then sync as below.

### Syncing the mirror

The mirror only ever receives the public branches from `origin` plus its own
fix branches; it never pushes back except on disclosure day. Before starting a
fix, and again before disclosure:

```
git fetch --prune --tags origin
for b in master $(python3 build-scripts/backport.py branches); do
  git push security "refs/remotes/origin/$b:refs/heads/$b"
done
git push security --tags
```

Do not use `git push --mirror`: it would also try to push `refs/pull/*` and
delete the mirror's fix branches.

### The nabto-common submodule

`nabto-common` is a submodule pointing at the public
`https://github.com/nabto/nabto-common`. If the fix is in `nabto-common`:

1. Make the fix in a private mirror of that repository too (e.g.
   `nabto/nabto-common-security`, created and synced the same way).
2. On the SDK fix branches in the mirror, bump the submodule to the fix commit
   **and** temporarily point the submodule URL at the private mirror, so that CI
   can fetch it:

   ```
   git config -f .gitmodules submodule.nabto-common.url https://github.com/nabto/nabto-common-security
   ```

   The workflows check out submodules with the workflow token, which can only
   read the repository it runs in; give the checkout a token with read access
   to the `nabto-common` mirror (e.g. the release app installed on both) in the
   mirror's copy of the workflows, or the submodule checkout fails.
3. Before disclosure, revert the `.gitmodules` change in a commit of its own on
   each fix branch, and push the `nabto-common` fix commit to the public
   `nabto-common` unchanged (same SHA) **before** the SDK pull requests, so the
   submodule pointer resolves there.

### Preparing the fix

1. Note the GHSA id of the draft advisory (`GHSA-xxxx-xxxx-xxxx`). Request a
   CVE from the draft advisory ("Request CVE"); GitHub is the CNA and assigns
   it when the advisory is reviewed.
2. Make the fix on a branch off `master` in the mirror, with a changelog entry
   under `### Security` which names the advisory, e.g.
   `changelog.d/ghsa-xxxx-xxxx-xxxx.md`:

   ```markdown
   ### Security
    * Fixed an out of bounds read in CoAP option parsing reachable by an
      unauthenticated client (GHSA-xxxx-xxxx-xxxx, CVE-YYYY-NNNNN).
   ```

   Keep commit messages and the entry factual but without exploit details;
   they become public on disclosure.
3. For each branch printed by `backport.py branches`, make a fix branch off it
   in the mirror and cherry-pick the fix with `-x`, as in RELEASING.md. Name
   them so that it is clear what they are for, e.g. `security/<topic>-master`,
   `security/<topic>-releases-5.16`.
4. Push every fix branch to the mirror and get CI green on each. Review happens
   in the mirror, as pull requests into the mirror's copies of the branches.
5. Fill in the draft advisory: affected versions (all releases of the patched
   branches before the fix) and patched versions (the next patch release of
   each, e.g. `5.16.1`). Add the reporter as a credited
   collaborator if they want credit.
6. Agree the disclosure date with the reporter. Arrange in advance for a
   second maintainer to be available that day: every pull request into
   `releases/**` needs an approving review.

### Disclosure day

1. Sync the mirror again. If a public branch moved, rebase the fix branch onto
   it and let CI pass again.
2. Push the fix branches to the public repository and open one pull request
   per branch, `master` first:

   ```
   git push origin security/<topic>-releases-5.16
   gh pr create --repo nabto/nabto-embedded-sdk --base releases/5.16 --head security/<topic>-releases-5.16
   ```

   Label the `master` pull request `no-backport`: its backports are the other
   fix branches, and the backport workflow must not open a second set.
3. Review and merge. The commits were reviewed in the mirror; the review here
   confirms that the branches are the ones that were tested.
4. Release every patched branch as described in RELEASING.md, by dispatching
   the `Release` workflow (`.github/workflows/release.yml`) on each branch
   with the inputs `version` (e.g. `5.16.1`) and `dry_run`. A dry run first,
   then the real run, e.g.

   ```
   gh workflow run release.yml --repo nabto/nabto-embedded-sdk \
     --ref releases/5.16 -f version=5.16.1 -f dry_run=true
   ```

5. Publish the security advisory once the releases are out. Publishing makes
   the GHSA and the CVE public.
6. Merge the pull requests which bring the new changelog blocks to `master`.
   The Release workflow opens one per release.

## Backporting public fixes

A public fix with a `### Security` changelog entry is made on `master` as
usual. The **Security Label Check** workflow fails such a pull request until it
has one of two labels:

 * `backport-to-patched`: once the pull request is merged, the **Backport**
   workflow cherry-picks its commits with `git cherry-pick -x` to every branch
   `backport.py branches` prints, pushes `backport-<pr>-to-<branch>` (with `/`
   replaced by `-`) and opens a pull request into that branch, titled like the
   original with `[<branch>] ` in front. Adding the label after the merge also
   starts it.
 * `no-backport`: the fix is not wanted on the release branches, e.g. because
   the bug only exists on `master`, or because the backports are done by hand
   (as for an embargoed fix).

The label `backport-to-latest`, which backports only to the newest minor, does
not satisfy the check: a security fix is owed to every patched branch. It is
meant for other fixes, see [RELEASING.md](../RELEASING.md).

Which commits are cherry-picked depends on how the pull request was merged:
for a merge commit, the commits of the pull request without the merge commit;
for a rebase merge, the rebased commits on `master`; for a squash merge, the
squash commit. Merges inside the pull request, e.g. of `master` into its
branch, are not cherry-picked. If such a merge records a change of its own,
like a conflict resolution, and the pull request was merged with a merge
commit, the workflow picks nothing: it comments on the pull request and fails,
and the backport is done by hand.

Where a cherry-pick does not apply, the workflow comments on the original pull
request with the conflicting files and the commands to do that backport by
hand, carries on with the other branches, and fails so the run shows up red.
Re-running it skips branches whose backport pull request exists and does not
repeat a comment.

Tokens: with only the default `GITHUB_TOKEN`, the backport pull requests do not
start CI (GitHub does not trigger workflows from that token's pushes; push a
commit to the branch to start it), and a fix which changes `.github/workflows/`
cannot be pushed at all, so the workflow comments with the manual commands
instead. Configuring a GitHub App in the repository variable `BACKPORT_APP_ID`
and the repository secret `BACKPORT_APP_PRIVATE_KEY`, with contents, pull
requests and workflows write access, removes both restrictions. It is a separate App from the one
which publishes releases, and must not be a bypass actor of the release branch
and tag rulesets: every workflow run in the repository can read repository
secrets.
