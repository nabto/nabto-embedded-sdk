#!/usr/bin/env python3
#
# Helpers for getting fixes from master onto the release branches, see
# RELEASING.md and doc/security_fixes.md. Used by .github/workflows/backport.yml
# and .github/workflows/security_label_check.yml, and usable by hand:
#
#   backport.py branches [--file BRANCHES.md] [--today YYYY-MM-DD]
#       Print the branches which currently receive security patches according
#       to the table in BRANCHES.md, one per line.
#
#   backport.py commits --merge-sha SHA --head-sha SHA --count N
#       Print, oldest first, the commits on master which a merged pull request
#       brought in and which are to be cherry-picked to a release branch. Run
#       inside a clone which has both SHAs.
#
#   backport.py branch-name PR BRANCH
#       Print the name of the backport branch, backport-<pr>-to-<branch>.
#
#   backport.py pr-body / manual-comment ...
#       Print the body of a backport pull request, or of the comment telling a
#       maintainer how to do a backport by hand.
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
import subprocess
import sys

SDK_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BACKPORT_LABEL = "backport-to-patched"
NO_BACKPORT_LABEL = "no-backport"


class BackportError(Exception):
    pass


# ---------------------------------------------------------------------------
# BRANCHES.md

_HEADER_RE = re.compile(
    r"^\|\s*Branch\s*\|\s*Latest release\s*\|\s*Patched until\s*\|\s*$",
    re.IGNORECASE)
_SEPARATOR_RE = re.compile(r"^\|(\s*:?-+:?\s*\|){3}\s*$")
_BRANCH_RE = re.compile(r"^(master|releases/\d+\.\d+|\d+\.\d+)$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_AFTER_RE = re.compile(
    r"^twelve months after (\d+\.\d+) is released$", re.IGNORECASE)
_NOT_RELEASE_RE = re.compile(r"^not a release branch$", re.IGNORECASE)


def parse_branches_table(text):
    """Return the rows of the BRANCHES.md table as (branch, patched_until)."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if _HEADER_RE.match(line.strip()):
            break
    else:
        raise BackportError(
            "BRANCHES.md: no table with the header "
            "'| Branch | Latest release | Patched until |'")
    if i + 1 >= len(lines) or not _SEPARATOR_RE.match(lines[i + 1].strip()):
        raise BackportError(
            "BRANCHES.md: the table header is not followed by a separator row")
    rows = []
    for line in lines[i + 2:]:
        line = line.strip()
        if not line.startswith("|"):
            break
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != 3:
            raise BackportError(
                "BRANCHES.md: expected 3 cells in table row: %s" % line)
        branch_cell, _, until = cells
        m = re.fullmatch(r"`([^`]+)`", branch_cell)
        if not m or not _BRANCH_RE.match(m.group(1)):
            raise BackportError(
                "BRANCHES.md: branch cell is not a backticked branch name "
                "(master, releases/X.Y or X.Y): %s" % branch_cell)
        rows.append((m.group(1), until))
    if not rows:
        raise BackportError("BRANCHES.md: the branch table has no rows")
    return rows


def _branch_version(branch):
    if branch == "master":
        return None
    return branch.split("/")[-1]


def patched_branches(rows, today):
    """The branches of rows which receive security patches on date today."""
    versions = {_branch_version(b) for b, _ in rows}
    result = []
    for branch, until in rows:
        if _NOT_RELEASE_RE.match(until):
            continue
        if branch == "master":
            raise BackportError(
                "BRANCHES.md: master must be 'Not a release branch', "
                "not '%s'" % until)
        if _DATE_RE.match(until):
            try:
                end = datetime.date.fromisoformat(until)
            except ValueError:
                raise BackportError(
                    "BRANCHES.md: invalid date '%s' for %s" % (until, branch))
            if today <= end:
                result.append(branch)
            continue
        m = _AFTER_RE.match(until)
        if m:
            if m.group(1) in versions:
                raise BackportError(
                    "BRANCHES.md: %s is patched until '%s', but %s is listed "
                    "in the table, so it has been released; replace the text "
                    "with the end date" % (branch, until, m.group(1)))
            result.append(branch)
            continue
        raise BackportError(
            "BRANCHES.md: cannot interpret 'Patched until' of %s: '%s'. "
            "Expected YYYY-MM-DD, 'Twelve months after X.Y is released' or "
            "'Not a release branch'" % (branch, until))
    return result


# ---------------------------------------------------------------------------
# Commits of a merged pull request

def git(*args, cwd=None):
    return subprocess.run(
        ["git"] + list(args), cwd=cwd, check=True, text=True,
        stdout=subprocess.PIPE).stdout


def _meta(sha, cwd=None):
    # What a rebase merge on GitHub keeps from the original commit: author
    # and author date and the message. The committer is rewritten.
    return git("show", "-s", "--date=raw",
               "--format=%an%x00%ae%x00%ad%x00%B", sha, cwd=cwd)


def _is_merge(sha, cwd=None):
    return len(git("rev-list", "--parents", "-n", "1", sha,
                   cwd=cwd).split()) > 2


def _is_clean_merge(sha, cwd=None):
    """Whether a merge commit is what git makes of its parents by itself."""
    parents = git("rev-list", "--parents", "-n", "1", sha, cwd=cwd).split()[1:]
    if len(parents) != 2:
        return False
    auto = subprocess.run(
        ["git", "merge-tree", "--write-tree", parents[0], parents[1]],
        cwd=cwd, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE)
    if auto.returncode != 0:
        # 1: the merge had conflicts, which the commit resolved by hand.
        return False
    return auto.stdout.split()[0] == git("rev-parse", sha + "^{tree}",
                                         cwd=cwd).strip()


def classify(merge_parents, head_sha, pr_metas, chain_metas):
    """Decide how a pull request was merged.

    merge_parents: parents of the commit GitHub reports as the merge commit.
    head_sha:      the head commit of the pull request.
    pr_metas:      metadata of the last len(pr_metas) commits of the pull
                   request, oldest first.
    chain_metas:   metadata of the same number of commits on the first parent
                   line of master ending in the merge commit, oldest first.

    Returns "merge", "rebase" or "squash".
    """
    if len(merge_parents) == 2:
        if merge_parents[1] == head_sha:
            return "merge"
        raise BackportError(
            "the merge commit's second parent %s is not the pull request head "
            "%s" % (merge_parents[1], head_sha))
    if len(merge_parents) != 1:
        raise BackportError(
            "the merge commit has %d parents" % len(merge_parents))
    if pr_metas and len(chain_metas) == len(pr_metas) and \
            chain_metas == pr_metas:
        return "rebase"
    return "squash"


def pr_commits(merge_sha, head_sha, count, cwd=None):
    """The commits to cherry-pick for a merged pull request, oldest first.

    merge commit: the commits of the pull request itself (merge^1..merge^2),
                  without merge commits, not the merge commit.
    rebase:       the rebased commits on master ending in merge_sha.
    squash:       the squash commit merge_sha.

    Merge commits inside the pull request, e.g. of master into its branch,
    are not cherry-picked. A merge commit pull request with such a merge which
    records a change of its own, like a conflict resolution, is refused:
    leaving the merge out would silently drop that change. A rebase merge
    drops those merges on master too, and a squash commit has their changes.
    """
    if count < 1:
        raise BackportError("a pull request has at least one commit")
    parents = git("rev-list", "--parents", "-n", "1", merge_sha,
                  cwd=cwd).split()[1:]
    if len(parents) == 1:
        # GitHub's commit count includes the merge commits inside the pull
        # request, which a rebase merge leaves out.
        inner = git("rev-list", "--reverse", "%s..%s" % (parents[0], head_sha),
                    cwd=cwd).split()
        if any(_is_merge(s, cwd) for s in inner):
            pr = [s for s in inner if not _is_merge(s, cwd)]
        else:
            pr = git("rev-list", "--reverse", "-n", str(count), head_sha,
                     cwd=cwd).split()
        chain = git("rev-list", "--reverse", "--first-parent", "-n",
                    str(len(pr)), merge_sha, cwd=cwd).split() if pr else []
        pr_metas = [_meta(s, cwd) for s in pr]
        chain_metas = [_meta(s, cwd) for s in chain]
    else:
        chain, pr_metas, chain_metas = [], [], []
    kind = classify(parents, head_sha, pr_metas, chain_metas)
    if kind == "merge":
        for m in git("rev-list", "--merges",
                     "%s..%s" % (parents[0], parents[1]), cwd=cwd).split():
            if not _is_clean_merge(m, cwd):
                raise BackportError(
                    "the merge commit %s inside the pull request records "
                    "changes of its own, e.g. a conflict resolution, which "
                    "cherry-picking the other commits would leave out; "
                    "backport this pull request by hand" % m)
        commits = git("rev-list", "--reverse", "--no-merges",
                      "%s..%s" % (parents[0], parents[1]), cwd=cwd).split()
        if not commits:
            raise BackportError("the merged pull request has no commits")
        return kind, commits
    if kind == "rebase":
        return kind, chain
    return kind, [merge_sha]


# ---------------------------------------------------------------------------
# Texts

def branch_name(pr, branch):
    return "backport-%d-to-%s" % (pr, branch.replace("/", "-"))


def pr_body(pr, branch, commits, old_changelog, default_token):
    lines = [
        "Backport of #%d to `%s`, made by the backport workflow because #%d "
        "has the `%s` label." % (pr, branch, pr, BACKPORT_LABEL),
        "",
        "Cherry-picked with `git cherry-pick -x`:",
        "",
    ]
    lines += [" * %s" % c for c in commits]
    if old_changelog:
        lines += [
            "",
            "`%s` predates `changelog.d/`: the entry file from #%d was added "
            "as a new file. Fold it into `CHANGELOG.md` by hand and delete "
            "it before this branch is released." % (branch, pr),
        ]
    if default_token:
        lines += [
            "",
            "This branch was pushed with the workflow's `GITHUB_TOKEN`, which "
            "does not start CI. Push a commit to the branch (e.g. "
            "`git commit --allow-empty -m 'Run CI'`) to run the checks.",
        ]
    return "\n".join(lines) + "\n"


def marker(pr, branch):
    return "<!-- backport-manual:%s -->" % branch_name(pr, branch)


def manual_comment(pr, branch, commits, reason, files):
    bb = branch_name(pr, branch)
    if reason == "conflict":
        if files:
            why = ("The cherry-pick to `%s` conflicts in:\n\n%s\n" %
                   (branch, "\n".join(" * `%s`" % f for f in files)))
        else:
            why = ("The cherry-pick to `%s` stopped without conflicting "
                   "files; the change may already be on that branch.\n" %
                   branch)
    elif reason == "workflows":
        why = ("The backport to `%s` changes `.github/workflows/`, which the "
               "workflow's `GITHUB_TOKEN` may not push. Configure the "
               "`BACKPORT_APP_ID`/`BACKPORT_APP_PRIVATE_KEY` app, or push it "
               "by hand.\n" % branch)
    else:
        why = "The backport to `%s` failed: %s\n" % (branch, reason)
    return (
        "%s\n"
        "%s\n"
        "To backport by hand:\n\n"
        "```\n"
        "git fetch origin\n"
        "git checkout -b %s origin/%s\n"
        "git cherry-pick -x %s\n"
        "# resolve, git add, git cherry-pick --continue\n"
        "git push -u origin %s\n"
        "gh pr create --base %s --head %s\n"
        "```\n\n"
        "Title the pull request like #%d with `[%s] ` in front.\n"
        % (marker(pr, branch), why, bb, branch, " ".join(commits), bb,
           branch, bb, pr, branch))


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
    s.add_argument("--file", default=os.path.join(SDK_DIR, "BRANCHES.md"))
    s.add_argument("--today", type=datetime.date.fromisoformat,
                   default=datetime.date.today())

    s = sub.add_parser("commits")
    s.add_argument("--merge-sha", required=True)
    s.add_argument("--head-sha", required=True)
    s.add_argument("--count", type=int, required=True)

    s = sub.add_parser("branch-name")
    s.add_argument("pr", type=int)
    s.add_argument("branch")

    s = sub.add_parser("pr-body")
    s.add_argument("--pr", type=int, required=True)
    s.add_argument("--branch", required=True)
    s.add_argument("--old-changelog", action="store_true")
    s.add_argument("--default-token", action="store_true")
    s.add_argument("commits", nargs="+")

    s = sub.add_parser("manual-comment")
    s.add_argument("--pr", type=int, required=True)
    s.add_argument("--branch", required=True)
    s.add_argument("--reason", required=True)
    s.add_argument("--file", action="append", default=[])
    s.add_argument("commits", nargs="+")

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
            for b in patched_branches(rows, a.today):
                print(b)
        elif a.cmd == "commits":
            kind, commits = pr_commits(a.merge_sha, a.head_sha, a.count)
            print("merged by %s: %s" % (kind, " ".join(commits)),
                  file=sys.stderr)
            for c in commits:
                print(c)
        elif a.cmd == "branch-name":
            print(branch_name(a.pr, a.branch))
        elif a.cmd == "pr-body":
            sys.stdout.write(pr_body(a.pr, a.branch, a.commits,
                                     a.old_changelog, a.default_token))
        elif a.cmd == "manual-comment":
            sys.stdout.write(manual_comment(a.pr, a.branch, a.commits,
                                            a.reason, a.file))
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
