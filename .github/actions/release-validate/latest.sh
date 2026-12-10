#!/bin/bash
#
# Prints true if publishing the final release <version> makes it the latest
# release of <repo>, else false: only a final release newer than every other
# published final release becomes the latest; a patch of an older minor does
# not. Needs gh with a token which can read the releases.
#
#   latest.sh <owner/repo> <version>

set -euo pipefail

REPO="$1"
VERSION="$2"

newest=$(gh release list --repo "$REPO" --exclude-drafts --exclude-pre-releases --limit 1000 \
    --json tagName --jq '.[].tagName' | { grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' || true; } | sed 's/^v//' | sort -V | tail -n 1)
echo "Newest final release: ${newest:-none}" >&2
if [ -z "$newest" ] || { [ "$newest" != "$VERSION" ] &&
    [ "$(printf '%s\n%s\n' "$newest" "$VERSION" | sort -V | tail -n 1)" = "$VERSION" ]; }; then
    echo true
else
    echo false
fi
