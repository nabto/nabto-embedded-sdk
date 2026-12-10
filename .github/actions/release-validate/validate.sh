#!/bin/bash
#
# Validate a release request for release.yml and resolve what to build.
#
# A release always releases the commit the workflow runs on, GITHUB_SHA, which
# is the tip of the branch it was dispatched on (gh workflow run --ref). No
# other commit is ever checked out and built, so the build recipe, the scripts
# and the Actions cache all belong to that branch. A release runs on
#   releases/X.Y  for any X.Y.Z or pre-release of it, if the branch exists, or
#   master        for X.Y.0 or a pre-release of it, if releases/X.Y does not
#                 exist yet; publishing creates it at the released commit.
# A dry run may run on any branch, and builds that branch.
#
# Input, from the environment:
#   INPUT_VERSION      the version to release, e.g. 5.16.1 or 5.17.0-rc.0, no v
#   INPUT_DRY_RUN      true for a dry run
#   GITHUB_EVENT_NAME  schedule makes a dry run with a made up version
#   GITHUB_REPOSITORY  owner/repo, for the GitHub API (gh needs GH_TOKEN in CI)
#   GITHUB_REF         the ref the workflow runs on, e.g. refs/heads/releases/5.16
#   GITHUB_SHA         the commit the workflow runs on, the one released
#   GITHUB_RUN_ID, GITHUB_RUN_NUMBER
#
# Output, to $GITHUB_OUTPUT if it is set, else to stdout:
#   version, tag, sha, release-branch, create-branch, prerelease, latest, dry-run
#
# In CI it runs in a clone of GITHUB_SHA with all branches fetched from origin.
#
# Run it locally from the top of a clone. GITHUB_REF defaults to the current
# branch. GITHUB_SHA defaults to the tip of GITHUB_REF on origin if GITHUB_REF
# is given, else to HEAD. When GITHUB_SHA is not HEAD, the changelog is checked
# in a temporary worktree of it, with changelog.py of this clone. E.g.
#   GITHUB_REPOSITORY=nabto/nabto-embedded-sdk \
#   GITHUB_REF=refs/heads/releases/5.16 INPUT_VERSION=5.16.1 \
#   .github/actions/release-validate/validate.sh

set -euo pipefail

REMOTE=${REMOTE:-origin}
REPO=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be owner/repo}
EVENT=${GITHUB_EVENT_NAME:-workflow_dispatch}
VERSION=${INPUT_VERSION:-}
DRY_RUN=${INPUT_DRY_RUN:-false}

TOP=$(git rev-parse --show-toplevel)
CHANGELOG_PY="$TOP/build-scripts/changelog.py"

errors=0

# A check which cannot hold in a dry run, e.g. green CI on a moving master or a
# changelog block for a made up version, is only a warning there.
fail() {
    if [ "$DRY_RUN" = true ]; then
        echo "::warning::$1"
    else
        echo "::error::$1"
        errors=$((errors + 1))
    fi
}

# Errors which make the remaining checks meaningless, in a dry run too.
die() {
    echo "::error::$1"
    exit 1
}

# A run on the wrong branch: an error for a release, a warning for a dry run,
# which may build any branch.
wrong_ref() {
    if [ "$DRY_RUN" = true ]; then
        echo "::warning::A release would stop here, the dry run goes on: $1"
    else
        die "$1"
    fi
}

output() {
    echo "$1=$2"
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
        echo "$1=$2" >> "$GITHUB_OUTPUT"
    fi
}

if [ "$EVENT" = schedule ]; then
    VERSION="0.0.0-dryrun.${GITHUB_RUN_NUMBER:-0}"
    DRY_RUN=true
fi
case "$DRY_RUN" in
    true|false) ;;
    *) die "dry_run must be true or false, not '$DRY_RUN'" ;;
esac

# --- The version ------------------------------------------------------------

semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(rc|alpha|beta|dryrun)\.(0|[1-9][0-9]*))?$'
if ! [[ "$VERSION" =~ $semver ]]; then
    die "'$VERSION' is not a version like 5.16.1, 5.17.0-rc.0, -alpha.N or -beta.N (no leading v)"
fi
MAJOR=${BASH_REMATCH[1]}
MINOR=${BASH_REMATCH[2]}
PATCH=${BASH_REMATCH[3]}
PRE_KIND=${BASH_REMATCH[5]}
if [ "$PRE_KIND" = dryrun ] && [ "$DRY_RUN" != true ]; then
    die "-dryrun versions are only for dry runs"
fi
PRERELEASE=false
if [ -n "$PRE_KIND" ]; then
    PRERELEASE=true
fi
FINAL="$MAJOR.$MINOR.$PATCH"
TAG="v$VERSION"
RELEASE_BRANCH="releases/$MAJOR.$MINOR"
echo "Version $VERSION, prerelease $PRERELEASE, release branch $RELEASE_BRANCH, dry run $DRY_RUN"

if [ -n "$(git ls-remote --tags "$REMOTE" "refs/tags/$TAG")" ]; then
    fail "The tag $TAG already exists"
fi
if [ "$PRERELEASE" = true ] && [ -n "$(git ls-remote --tags "$REMOTE" "refs/tags/v$FINAL")" ]; then
    fail "v$FINAL is already released, so $VERSION would be a pre-release of a released version"
fi

# --- The commit ---------------------------------------------------------------

if [ -z "${GITHUB_REF:-}" ]; then
    GITHUB_REF=$(git symbolic-ref -q HEAD) || die "HEAD is detached; set GITHUB_REF to the branch to validate, e.g. refs/heads/releases/$MAJOR.$MINOR"
fi
RUN_BRANCH=
if [[ "$GITHUB_REF" == refs/heads/* ]]; then
    RUN_BRANCH=${GITHUB_REF#refs/heads/}
fi

BRANCH_EXISTS=false
if [ -n "$(git ls-remote --heads "$REMOTE" "refs/heads/$RELEASE_BRANCH")" ]; then
    BRANCH_EXISTS=true
    git fetch -q "$REMOTE" "+refs/heads/$RELEASE_BRANCH:refs/remotes/$REMOTE/$RELEASE_BRANCH"
fi

if [ -n "${GITHUB_SHA:-}" ]; then
    SHA=$(git rev-parse -q --verify "$GITHUB_SHA^{commit}") || die "GITHUB_SHA $GITHUB_SHA is not a commit in this clone"
elif [ -n "$RUN_BRANCH" ] && [ -n "$(git ls-remote --heads "$REMOTE" "$GITHUB_REF")" ]; then
    git fetch -q "$REMOTE" "+$GITHUB_REF:refs/remotes/$REMOTE/$RUN_BRANCH"
    SHA=$(git rev-parse --verify "refs/remotes/$REMOTE/$RUN_BRANCH^{commit}")
else
    SHA=$(git rev-parse --verify "HEAD^{commit}")
fi
echo "Releasing $SHA, the workflow runs on $GITHUB_REF"

# Where a release of this version must run. The branch is protected, so its tip
# is reviewed code, and the release builds only ever run that code.
dispatch="gh workflow run release.yml --ref $RELEASE_BRANCH -f version=$VERSION"
if [ "$BRANCH_EXISTS" = true ]; then
    BASE=$RELEASE_BRANCH
    if [ "$RUN_BRANCH" != "$RELEASE_BRANCH" ]; then
        wrong_ref "$VERSION must be released from $RELEASE_BRANCH, not $GITHUB_REF. Run: $dispatch"
    fi
elif [ "$PATCH" = 0 ]; then
    # The first release of a minor, or one of its pre-releases, is made from
    # master; publishing it creates the release branch.
    BASE=master
    if [ "$RUN_BRANCH" != master ]; then
        wrong_ref "$RELEASE_BRANCH does not exist yet, so $VERSION must be released from master, not $GITHUB_REF. Run: gh workflow run release.yml --ref master -f version=$VERSION"
    fi
else
    BASE=
    wrong_ref "$RELEASE_BRANCH does not exist, and only $MAJOR.$MINOR.0 (or a pre-release of it) can be released from master, which creates the branch."
fi

# The run is on the branch tip as it was when the workflow was dispatched. A
# commit pushed since is not released, but the released commit must still be
# on the branch; the Publish job checks this again just before it publishes.
if [ -n "$BASE" ] && [ "$RUN_BRANCH" = "$BASE" ]; then
    git fetch -q "$REMOTE" "+refs/heads/$BASE:refs/remotes/$REMOTE/$BASE"
    if ! git merge-base --is-ancestor "$SHA" "refs/remotes/$REMOTE/$BASE"; then
        fail "$SHA is not on $BASE in $REMOTE"
    fi
fi

# --- CI on the commit -----------------------------------------------------------

# The test matrix is not run again; every workflow and check on the commit must
# have finished, and none may have failed. Runs of release.yml are left out,
# which includes this run and the builds it calls.
check_ci() {
    local runs suites checks status ok bad pending

    # Fields: workflow_id, event, head_branch, path, name, status, conclusion,
    # check_suite_id, run_number.
    runs=$(gh api --paginate "repos/$REPO/actions/runs?head_sha=$SHA&per_page=100" \
        --jq '.workflow_runs[] | [.workflow_id, .event, .head_branch, .path, .name, .status, (.conclusion // ""), .check_suite_id, .run_number] | @tsv')
    suites=$(awk -F'\t' '$4 == ".github/workflows/release.yml" { print $8 }' <<< "$runs")
    # The newest run per workflow, event and branch counts; older ones were
    # superseded.
    runs=$(awk -F'\t' 'NF && $4 != ".github/workflows/release.yml"' <<< "$runs" |
        sort -t$'\t' -k1,1 -k2,2 -k3,3 -k9,9nr | awk -F'\t' '!seen[$1 FS $2 FS $3]++')

    # Fields: check_suite_id, app, name, status, conclusion, started_at. The
    # newest check run per suite and name counts, as a re-run of a job adds a
    # new check run to the same suite.
    checks=$(gh api --paginate "repos/$REPO/commits/$SHA/check-runs?per_page=100" \
        --jq '.check_runs[] | [.check_suite.id, .app.slug, .name, .status, (.conclusion // ""), (.started_at // "")] | @tsv' |
        awk -F'\t' -v suites="$suites" 'BEGIN { n = split(suites, s, "\n"); for (i = 1; i <= n; i++) own[s[i]] = 1 } NF && !($1 in own)' |
        sort -t$'\t' -k1,1 -k3,3 -k6,6r | awk -F'\t' '!seen[$1 FS $3]++')

    pending=$( (awk -F'\t' '$6 != "completed" { print "  workflow " $5 " (" $2 "): " $6 }' <<< "$runs"
                awk -F'\t' '$4 != "completed" { print "  check " $3 " (" $2 "): " $4 }' <<< "$checks") | sed '/^$/d')
    bad=$( (awk -F'\t' '$6 == "completed" && $7 != "success" && $7 != "skipped" && $7 != "neutral" { print "  workflow " $5 " (" $2 "): " $7 }' <<< "$runs"
            awk -F'\t' '$4 == "completed" && $5 != "success" && $5 != "skipped" && $5 != "neutral" { print "  check " $3 " (" $2 "): " $5 }' <<< "$checks") | sed '/^$/d')

    ok=true
    if [ -z "$checks" ]; then
        fail "No CI has run on $SHA. Push it to master or $RELEASE_BRANCH through a pull request first."
        ok=false
    fi
    if [ -n "$pending" ]; then
        echo "$pending"
        fail "CI on $SHA has not finished: $(wc -l <<< "$pending") workflow(s) or check(s) above are still running"
        ok=false
    fi
    if [ -n "$bad" ]; then
        echo "$bad"
        fail "CI on $SHA did not pass: $(wc -l <<< "$bad") workflow(s) or check(s) above failed or were cancelled"
        ok=false
    fi

    status=$(gh api "repos/$REPO/commits/$SHA/status" --jq '"\(.total_count) \(.state)"')
    if [ "${status% *}" != 0 ] && [ "${status#* }" != success ]; then
        fail "The combined commit status of $SHA is ${status#* }"
        ok=false
    fi
    if [ "$ok" = true ]; then
        echo "CI on $SHA has passed ($(wc -l <<< "$checks") checks)"
    fi
}
check_ci

# --- The changelog ------------------------------------------------------------

# A final release needs its block in CHANGELOG.md and every changelog.d entry
# folded into it. A pre-release takes its notes from the pending entries, so it
# needs at least one: without this check the Publish job would only find out
# after it was approved.
#
# In CI the checkout is the released commit. Locally GITHUB_SHA may be another
# commit than HEAD; it is then checked in a temporary worktree.
if [ "$(git rev-parse HEAD)" = "$SHA" ]; then
    target=$TOP
elif [ "${GITHUB_ACTIONS:-}" = true ]; then
    die "The checkout is at $(git rev-parse HEAD), not at the released commit $SHA"
else
    target=$(mktemp -d)
    trap 'git worktree remove --force "$target" >/dev/null 2>&1 || true; rm -rf "$target"' EXIT
    git worktree add -q --detach "$target" "$SHA"
fi
if [ ! -f "$CHANGELOG_PY" ]; then
    fail "build-scripts/changelog.py is missing in $TOP. The release workflow makes the release notes with it, so the released branch needs it: bring build-scripts/changelog.py, changelog.d/ and the release workflow from master to ${BASE:-the branch} in a pull request first."
elif [ "$PRERELEASE" = true ]; then
    if ! python3 "$CHANGELOG_PY" --repo "$target" notes --pending > /dev/null; then
        fail "changelog.d on $SHA has no valid pending entries. The release notes of a pre-release are made from them, so there is nothing to pre-release."
    fi
else
    if ! python3 "$CHANGELOG_PY" --repo "$target" notes "$VERSION" > /dev/null; then
        fail "CHANGELOG.md on $SHA has no block for $VERSION. Fold the changelog.d entries with 'build-scripts/changelog.py fold $VERSION' in a pull request to ${BASE:-$RELEASE_BRANCH} first."
    fi
    leftover=$(find "$target/changelog.d" -maxdepth 1 -type f ! -name 00README.md -printf '%f\n' 2>/dev/null | sort || true)
    if [ -n "$leftover" ]; then
        fail "changelog.d on $SHA still has entries which are not in the $VERSION block: $(echo "$leftover" | tr '\n' ' ')"
    fi
fi

# --- Latest -------------------------------------------------------------------

# Only a final release newer than every other final release becomes the latest
# release; a patch of an older minor does not.
LATEST=false
if [ "$PRERELEASE" = false ]; then
    newest=$(gh release list --repo "$REPO" --exclude-drafts --exclude-pre-releases --limit 1000 \
        --json tagName --jq '.[].tagName' | { grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' || true; } | sed 's/^v//' | sort -V | tail -n 1)
    if [ -z "$newest" ] || { [ "$newest" != "$VERSION" ] &&
        [ "$(printf '%s\n%s\n' "$newest" "$VERSION" | sort -V | tail -n 1)" = "$VERSION" ]; }; then
        LATEST=true
    fi
    echo "Newest final release: ${newest:-none}; $VERSION becomes the latest release: $LATEST"
fi

if [ "$errors" -gt 0 ]; then
    die "$errors check(s) failed, see above"
fi

# A dry run makes a draft release under a tag nobody else uses, so deleting it
# afterwards can never touch a real release.
if [ "$DRY_RUN" = true ]; then
    TAG="dryrun-${GITHUB_RUN_ID:-local}"
fi
CREATE_BRANCH=false
if [ "$BRANCH_EXISTS" = false ]; then
    CREATE_BRANCH=true
fi

output version "$VERSION"
output tag "$TAG"
output sha "$SHA"
output release-branch "$RELEASE_BRANCH"
output create-branch "$CREATE_BRANCH"
output prerelease "$PRERELEASE"
output latest "$LATEST"
output dry-run "$DRY_RUN"
