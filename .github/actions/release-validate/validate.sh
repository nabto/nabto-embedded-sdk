#!/bin/bash
#
# Validate a release request for release.yml and resolve what to build.
#
# Input, from the environment:
#   INPUT_VERSION      the version to release, e.g. 5.16.1 or 5.17.0-rc.0, no v
#   INPUT_REF          optional branch, tag or commit to release
#   INPUT_DRY_RUN      true for a dry run
#   GITHUB_EVENT_NAME  schedule makes a dry run of master with a made up version
#   GITHUB_REPOSITORY  owner/repo, for the GitHub API (gh needs GH_TOKEN in CI)
#   GITHUB_REF         the ref the workflow runs from; a release must use master
#   GITHUB_RUN_ID, GITHUB_RUN_NUMBER
#
# Output, to $GITHUB_OUTPUT if it is set, else to stdout:
#   version, tag, sha, release-branch, create-branch, prerelease, latest, dry-run
#
# It runs in a clone of the repository with all branches fetched from origin.
# The changelog is checked with build-scripts/changelog.py of the checkout this
# script is in, run on a worktree of the commit being released, so a release
# branch made before the script existed can be released too.
#
# Run it locally from the top of a clone after git fetch origin, e.g.
#   GITHUB_REPOSITORY=nabto/nabto-embedded-sdk GITHUB_REF=refs/heads/master \
#   INPUT_VERSION=5.16.1 .github/actions/release-validate/validate.sh

set -euo pipefail

REMOTE=${REMOTE:-origin}
REPO=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be owner/repo}
EVENT=${GITHUB_EVENT_NAME:-workflow_dispatch}
VERSION=${INPUT_VERSION:-}
REF=${INPUT_REF:-}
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

output() {
    echo "$1=$2"
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
        echo "$1=$2" >> "$GITHUB_OUTPUT"
    fi
}

if [ "$EVENT" = schedule ]; then
    VERSION="0.0.0-dryrun.${GITHUB_RUN_NUMBER:-0}"
    REF=master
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

if [ "$DRY_RUN" != true ] && [ "${GITHUB_REF:-}" != refs/heads/master ]; then
    die "A release must run the workflow from master, not ${GITHUB_REF:-an unknown ref}. A dry run may use any branch."
fi

if [ -n "$(git ls-remote --tags "$REMOTE" "refs/tags/$TAG")" ]; then
    fail "The tag $TAG already exists"
fi
if [ "$PRERELEASE" = true ] && [ -n "$(git ls-remote --tags "$REMOTE" "refs/tags/v$FINAL")" ]; then
    fail "v$FINAL is already released, so $VERSION would be a pre-release of a released version"
fi

# --- The commit ---------------------------------------------------------------

BRANCH_EXISTS=false
if [ -n "$(git ls-remote --heads "$REMOTE" "refs/heads/$RELEASE_BRANCH")" ]; then
    BRANCH_EXISTS=true
    git fetch -q "$REMOTE" "+refs/heads/$RELEASE_BRANCH:refs/remotes/$REMOTE/$RELEASE_BRANCH"
fi
git fetch -q "$REMOTE" "+refs/heads/master:refs/remotes/$REMOTE/master"

if [ "$BRANCH_EXISTS" = true ]; then
    BASE=$RELEASE_BRANCH
elif [ "$PATCH" = 0 ]; then
    # The first release of a minor, or one of its pre-releases, is made from
    # master; publishing it creates the release branch.
    BASE=master
else
    die "$RELEASE_BRANCH does not exist, and only an X.Y.0 release (or its pre-release) can be made from master"
fi
if [ -z "$REF" ]; then
    REF=$BASE
fi

if ! [[ "$REF" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]] || [[ "$REF" == *..* ]]; then
    die "'$REF' is not a branch, tag or commit name"
fi
if [[ "$REF" =~ ^[0-9a-f]{40}$ ]]; then
    git fetch -q "$REMOTE" "$REF" 2>/dev/null || true
    SHA=$(git rev-parse -q --verify "$REF^{commit}") || die "Commit $REF does not exist"
elif [ -n "$(git ls-remote --heads "$REMOTE" "refs/heads/$REF")" ]; then
    git fetch -q "$REMOTE" "+refs/heads/$REF:refs/remotes/$REMOTE/$REF"
    SHA=$(git rev-parse --verify "refs/remotes/$REMOTE/$REF^{commit}")
elif [ -n "$(git ls-remote --tags "$REMOTE" "refs/tags/$REF")" ]; then
    git fetch -q "$REMOTE" "+refs/tags/$REF:refs/tags/$REF"
    SHA=$(git rev-parse --verify "refs/tags/$REF^{commit}")
else
    die "'$REF' is not a branch or tag in $REMOTE, nor a full commit id"
fi
echo "Releasing $REF at $SHA"

if ! git merge-base --is-ancestor "$SHA" "refs/remotes/$REMOTE/$BASE"; then
    fail "$SHA ($REF) is not on $BASE; $VERSION must be released from $BASE"
fi

# The builds check out and run the code of $SHA. A run from master or a release
# branch can write to that branch's Actions cache, which later release builds
# restore, so there it only builds reviewed code: a commit on master or on a
# release branch. This holds for a dry run too. To dry run other code, run the
# workflow from that branch (gh workflow run --ref), which has its own cache.
case "${GITHUB_REF:-}" in
    refs/heads/master|refs/heads/releases/*)
        reviewed=false
        while read -r branch; do
            if git merge-base --is-ancestor "$SHA" "$branch"; then
                reviewed=true
                break
            fi
        done < <(git for-each-ref --format='%(refname)' "refs/remotes/$REMOTE/master" "refs/remotes/$REMOTE/releases")
        if [ "$reviewed" != true ]; then
            die "$SHA ($REF) is on neither master nor a release branch. A workflow run from ${GITHUB_REF#refs/heads/} only builds reviewed commits; to dry run a branch, run the workflow from that branch with --ref."
        fi
        ;;
esac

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
if [ ! -f "$CHANGELOG_PY" ]; then
    fail "$CHANGELOG_PY does not exist"
else
    target=$(mktemp -d)
    trap 'git worktree remove --force "$target" >/dev/null 2>&1 || true; rm -rf "$target"' EXIT
    git worktree add -q --detach "$target" "$SHA"
    if [ "$PRERELEASE" = true ]; then
        if ! python3 "$CHANGELOG_PY" --repo "$target" notes --pending > /dev/null; then
            fail "changelog.d on $SHA has no valid pending entries. The release notes of a pre-release are made from them, so there is nothing to pre-release."
        fi
    else
        if ! python3 "$CHANGELOG_PY" --repo "$target" notes "$VERSION" > /dev/null; then
            fail "CHANGELOG.md on $SHA has no block for $VERSION. Fold the changelog.d entries with 'build-scripts/changelog.py fold $VERSION' in a pull request to $BASE first."
        fi
        leftover=$(find "$target/changelog.d" -maxdepth 1 -type f ! -name 00README.md -printf '%f\n' 2>/dev/null | sort || true)
        if [ -n "$leftover" ]; then
            fail "changelog.d on $SHA still has entries which are not in the $VERSION block: $(echo "$leftover" | tr '\n' ' ')"
        fi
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
