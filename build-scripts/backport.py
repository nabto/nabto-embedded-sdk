#!/usr/bin/env python3
#
# Helpers for getting fixes from master onto the release branches, see
# RELEASING.md and doc/security_fixes.md. Used by .github/workflows/backport.yml
# and .github/workflows/security_label_check.yml, and usable by hand:
#
#   backport.py branches [--latest] [--file BRANCHES.md] [--today YYYY-MM-DD]
#       Print the branches which currently receive security patches according
#       to the table in BRANCHES.md, one per line. With --latest, only the one
#       of the newest minor.
#
#   backport.py security-check --labels-json JSON [--root DIR] FILE...
#       Fail when one of the changed FILEs is a changelog.d/ entry with a
#       "### Security" section and the pull request has neither the
#       backport-to-patched nor the no-backport label.
#
# Only the python standard library is used. Tests: build-scripts/test_backport.py

import argparse
import datetime
import json
import os
import re
import sys

SDK_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BACKPORT_LABEL = "backport-to-patched"
LATEST_LABEL = "backport-to-latest"
NO_BACKPORT_LABEL = "no-backport"


class BackportError(Exception):
    pass


# ---------------------------------------------------------------------------
# BRANCHES.md

# The table has two columns. The first holds a branch name in backticks, the
# second the last day the branch receives security fixes as YYYY-MM-DD, or
# NO_END_DATE when no end date has been set. Anything else is an error: fix
# the table then, this script does not guess.

NO_END_DATE = "\u2014"  # an em dash

_HEADER_RE = re.compile(r"^\|\s*Branch\s*\|\s*Patched until\s*\|$",
                        re.IGNORECASE)
_BRANCH_RE = re.compile(r"^`(releases/\d+\.\d+|\d+\.\d+)`$")


def parse_branches_table(text):
    """Return the rows of the BRANCHES.md table as (branch, end date or None).
    """
    lines = [line.strip() for line in text.splitlines()]
    for i, line in enumerate(lines):
        if _HEADER_RE.match(line):
            break
    else:
        raise BackportError(
            "BRANCHES.md: no table with the header "
            "'| Branch | Patched until |'")
    rows = []
    for line in lines[i + 2:]:
        if not line.startswith("|"):
            break
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != 2:
            raise BackportError(
                "BRANCHES.md: expected 2 cells in table row: %s" % line)
        m = _BRANCH_RE.match(cells[0])
        if not m:
            raise BackportError(
                "BRANCHES.md: branch cell is not a backticked branch name "
                "(releases/X.Y or X.Y): %s" % cells[0])
        end = None
        if cells[1] != NO_END_DATE:
            try:
                end = datetime.datetime.strptime(cells[1], "%Y-%m-%d").date()
            except ValueError:
                raise BackportError(
                    "BRANCHES.md: 'Patched until' of %s is '%s', expected a "
                    "date as YYYY-MM-DD or %s for no end date" %
                    (m.group(1), cells[1], NO_END_DATE))
        rows.append((m.group(1), end))
    if not rows:
        raise BackportError("BRANCHES.md: the branch table has no rows")
    return rows


def patched_branches(rows, today):
    """The branches of rows which receive security patches on date today."""
    return [branch for branch, end in rows if end is None or today <= end]


def latest_branch(rows, today):
    """The patched branch of the newest minor on date today."""
    patched = patched_branches(rows, today)
    if not patched:
        raise BackportError("BRANCHES.md: no branch is patched")
    return max(patched, key=lambda b: tuple(
        int(n) for n in b.split("/")[-1].split(".")))


# ---------------------------------------------------------------------------
# Security label check

_SECURITY_RE = re.compile(r"^###\s+Security\s*$", re.MULTILINE)


def security_entries(files, root):
    found = []
    for f in files:
        if not (f.startswith("changelog.d/") and f.endswith(".md")):
            continue
        if f == "changelog.d/00README.md":
            continue
        path = os.path.join(root, f)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as fh:
            if _SECURITY_RE.search(fh.read()):
                found.append(f)
    return found


def security_check(files, labels, root):
    """Return an error message, or None when the pull request is fine."""
    entries = security_entries(files, root)
    if not entries:
        return None
    has_backport = BACKPORT_LABEL in labels
    has_no = NO_BACKPORT_LABEL in labels
    if has_backport and has_no:
        return ("The pull request has both the `%s` and the `%s` label; "
                "remove one of them." % (BACKPORT_LABEL, NO_BACKPORT_LABEL))
    if has_backport or has_no:
        return None
    return (
        "%s has a `### Security` section, so the fix is owed to every "
        "branch BRANCHES.md lists as patched. Add the label `%s` to have it "
        "cherry-picked to those branches when this pull request is merged, "
        "or the label `%s` if it must not be backported (e.g. the bug only "
        "exists on master). See doc/security_fixes.md."
        % (", ".join(entries), BACKPORT_LABEL, NO_BACKPORT_LABEL))


# ---------------------------------------------------------------------------

def main(argv=None):
    p = argparse.ArgumentParser(
        description="Backport helpers, see the comment at the top.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("branches")
    s.add_argument("--latest", action="store_true")
    s.add_argument("--file", default=os.path.join(SDK_DIR, "BRANCHES.md"))
    s.add_argument("--today", type=datetime.date.fromisoformat,
                   default=datetime.date.today())

    s = sub.add_parser("security-check")
    s.add_argument("--labels-json", required=True,
                   help="JSON list of label names")
    s.add_argument("--root", default=".")
    s.add_argument("files", nargs="*")

    a = p.parse_args(argv)
    try:
        if a.cmd == "branches":
            with open(a.file, encoding="utf-8") as fh:
                rows = parse_branches_table(fh.read())
            if a.latest:
                print(latest_branch(rows, a.today))
            else:
                for b in patched_branches(rows, a.today):
                    print(b)
        elif a.cmd == "security-check":
            labels = json.loads(a.labels_json)
            if not isinstance(labels, list):
                raise BackportError("--labels-json must be a JSON list")
            msg = security_check(a.files, labels, a.root)
            if msg:
                print("::error title=Security changelog entry needs a "
                      "backport label::%s" % msg)
                return 1
            print("ok")
    except BackportError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
