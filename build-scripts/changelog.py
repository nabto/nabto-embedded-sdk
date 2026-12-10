#!/usr/bin/env python3
#
# Assemble CHANGELOG.md from the entry files in changelog.d/, following the
# rules in changelog.d/00README.md, so that a release does not depend on doing
# them by hand.
#
#   changelog.py fold <version> [--date YYYY-MM-DD]
#       Release branch: build the block for <version> from the changelog.d/
#       entries, insert it under "# Changelog" and remove the entry files.
#   changelog.py import <ref> <version>
#       master: copy the <version> block from CHANGELOG.md at <ref> (the release
#       branch) into CHANGELOG.md in version order, and for a minor release
#       remove the entry files the release consumed.
#   changelog.py notes <version> | --pending
#       Print the body of a block, or of the block fold would build, for use as
#       GitHub release notes.
#   changelog.py check
#       Validate the entry files and the headings of CHANGELOG.md.
#
# Pre-release versions (5.17.0-rc.0) never get a block in CHANGELOG.md; their
# release notes are made with "notes --pending".
#
# Only the python standard library is used.

import argparse
import datetime
import os
import re
import subprocess
import sys

SDK_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The valid sections of an entry, in the order they appear in a release.
SECTIONS = ["Breaking changes", "Added", "Changed", "Removed", "Bug fixes", "Security"]

ENTRY_DIR = "changelog.d"
README = "00README.md"
CHANGELOG = "CHANGELOG.md"
TITLE = "# Changelog"

VERSION_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$")
# New blocks use "## [5.16.0] 2026-12-09"; old ones "## [5.7.0] - 2021-09-21"
# or no date at all.
HEADING_RE = re.compile(r"^## \[([^\]]+)\](?:(?: -)? (\d{4}-\d{2}-\d{2}))?\s*$")


class Error(Exception):
    pass


# --- versions ---------------------------------------------------------------

def parse_version(text):
    """Return a key ordering versions by semver precedence, e.g. 5.1 == 5.1.0
    and 5.16.0-rc.1 < 5.16.0."""
    m = VERSION_RE.match(text)
    if not m:
        raise Error("not a version: '%s'" % text)
    major, minor, patch, pre = m.groups()
    core = (int(major), int(minor), int(patch or 0))
    if pre is None:
        return core + ((1,),)
    ids = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre.split("."))
    return core + ((0, ids),)


def is_prerelease(version):
    return parse_version(version)[3][0] == 0


# --- entry files --------------------------------------------------------------

def entry_names(repo):
    """Every file in changelog.d/ except the README, sorted by filename."""
    path = os.path.join(repo, ENTRY_DIR)
    if not os.path.isdir(path):
        return []
    return sorted(n for n in os.listdir(path)
                  if n != README and os.path.isfile(os.path.join(path, n)))


def trim(lines):
    start, end = 0, len(lines)
    while start < end and not lines[start].strip():
        start += 1
    while end > start and not lines[end - 1].strip():
        end -= 1
    return lines[start:end]


def parse_sections(lines, where):
    """Split lines into {section: bullet lines}. Returns (sections, errors),
    errors as "<where>:<line>: message". where is the file name; line numbers
    count from 1."""
    sections = {}
    errors = []
    current = None
    start = {}

    def err(lineno, msg):
        errors.append("%s:%d: %s" % (where, lineno, msg))

    for lineno, line in enumerate(lines, 1):
        if line.startswith("#"):
            m = re.match(r"^### (.+?)\s*$", line)
            name = m.group(1) if m else None
            if name not in SECTIONS:
                err(lineno, "unknown heading '%s'; the sections are: %s"
                    % (line.rstrip(), ", ".join("### " + s for s in SECTIONS)))
                current = None
                continue
            # The order of the sections in an entry does not matter: the
            # release writes them in SECTIONS order.
            if name in sections:
                err(lineno, "section '### %s' appears twice" % name)
            current = name
            sections.setdefault(name, [])
            start.setdefault(name, lineno)
            continue
        if current is None:
            if line.strip() and not errors:
                err(lineno, "text before the first '### <section>' heading")
            continue
        sections[current].append((lineno, line))

    result = {}
    for name, numbered in sections.items():
        body = trim([line for _, line in numbered])
        result[name] = body
        if not body:
            err(start[name], "section '### %s' is empty" % name)
            continue
        if not body[0].startswith(" * "):
            err(next(n for n, line in numbered if line.strip()),
"a section starts with a bullet written as ' * '")
        for lineno, line in numbered:
            if line.strip() and not line.startswith(" "):
                err(lineno, "line is not part of a bullet (bullets are ' * ', "
                    "continuation lines are indented)")
    return result, errors


def read_entries(repo):
    """Parse every entry file. Returns ([(name, sections)], errors)."""
    entries = []
    errors = []
    for name in entry_names(repo):
        rel = "%s/%s" % (ENTRY_DIR, name)
        if not name.endswith(".md"):
            errors.append("%s:1: entry files are named <name>.md" % rel)
            continue
        with open(os.path.join(repo, rel), encoding="utf-8") as f:
            lines = f.read().split("\n")
        if not any(line.strip() for line in lines):
            errors.append("%s:1: entry is empty" % rel)
            continue
        sections, errs = parse_sections(lines, rel)
        if not sections and not errs:
            errs.append("%s:1: no '### <section>' heading" % rel)
        errors += errs
        entries.append((name, sections))
    return entries, errors


def valid_entries(repo):
    entries, errors = read_entries(repo)
    if errors:
        raise Error("invalid changelog entries:\n" + "\n".join(errors))
    if not entries:
        raise Error("no entries in %s/" % ENTRY_DIR)
    return entries


def render_body(entries):
    """The sections of a block: each section once, in README order, with the
    bullets of the entries concatenated in filename order."""
    body = []
    for section in SECTIONS:
        bullets = [l for _, secs in entries for l in secs.get(section, [])]
        if bullets:
            if body:
                body.append("")
            body += ["### " + section] + bullets
    return body


# --- CHANGELOG.md -------------------------------------------------------------

def read_changelog_text(repo):
    path = os.path.join(repo, CHANGELOG)
    if not os.path.isfile(path):
        raise Error("%s not found" % path)
    with open(path, encoding="utf-8") as f:
        return f.read()


def write_changelog(repo, lines):
    with open(os.path.join(repo, CHANGELOG), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def headings(lines):
    """[(index, version)] for every '## [<version>]' heading."""
    result = []
    for i, line in enumerate(lines):
        m = HEADING_RE.match(line)
        if m:
            result.append((i, m.group(1)))
    return result


def find_block(lines, version):
    """The lines of the block for version, heading included, trailing blank
    lines excluded; None if there is none."""
    for i, v in headings(lines):
        if v == version:
            end = i + 1
            while end < len(lines) and not lines[end].startswith("## "):
                end += 1
            return trim(lines[i:end])
    return None


def insert_block(lines, block, version):
    """Insert block above the first heading of a lower version. The file has a
    single trailing newline, i.e. lines ends with ''."""
    key = parse_version(version)
    for i, v in headings(lines):
        if parse_version(v) < key:
            return lines[:i] + block + [""] + lines[i:]
    return trim(lines) + [""] + block + [""]


def check_changelog(lines):
    errors = []
    where = CHANGELOG
    if not lines or lines[0] != TITLE:
        errors.append("%s:1: the first line must be '%s'" % (where, TITLE))
    seen = {}
    previous = None
    for i, line in enumerate(lines):
        if not line.startswith("## "):
            continue
        m = HEADING_RE.match(line)
        if not m:
            errors.append("%s:%d: heading is not '## [<version>] <YYYY-MM-DD>'"
                          % (where, i + 1))
            continue
        version = m.group(1)
        try:
            key = parse_version(version)
        except Error as e:
            errors.append("%s:%d: %s" % (where, i + 1, e))
            continue
        if key in seen:
            errors.append("%s:%d: version %s already at line %d"
                          % (where, i + 1, version, seen[key]))
        elif previous and key > previous[0]:
            errors.append("%s:%d: %s is above it at line %d; versions go newest first"
                          % (where, i + 1, previous[1], previous[2]))
        seen[key] = i + 1
        previous = (key, version, i + 1)
    if not seen:
        errors.append("%s: no '## [<version>]' headings" % where)
    return errors


# --- git ------------------------------------------------------------------------

def git(repo, *args, check=True):
    p = subprocess.run(["git"] + list(args), cwd=repo, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise Error("git %s failed: %s" % (" ".join(args), p.stderr.strip()))
    return p


def in_git_work_tree(repo):
    p = git(repo, "rev-parse", "--is-inside-work-tree", check=False)
    return p.returncode == 0 and p.stdout.strip() == "true"


def remove_entries(repo, names):
    """git rm the tracked entry files, delete the others."""
    paths = ["%s/%s" % (ENTRY_DIR, n) for n in names]
    tracked = set()
    if in_git_work_tree(repo) and paths:
        tracked = set(git(repo, "ls-files", "--", *paths).stdout.split())
        if tracked:
            git(repo, "rm", "-q", "--", *sorted(tracked))
    for p in paths:
        if p not in tracked:
            os.remove(os.path.join(repo, p))
    for p in paths:
        print("removed %s" % p)


# --- commands ---------------------------------------------------------------------

def cmd_fold(args):
    repo, version = args.repo, args.version
    if is_prerelease(version):
        raise Error("%s is a pre-release; pre-releases get no block in %s, use "
                    "'notes --pending' for their release notes" % (version, CHANGELOG))
    date = args.date or datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
        raise Error("date must be YYYY-MM-DD: '%s'" % date)
    datetime.date.fromisoformat(date)
    lines = read_changelog_text(repo).split("\n")
    if find_block(lines, version) is not None:
        raise Error("%s already has a block for %s" % (CHANGELOG, version))
    existing = headings(lines)
    if existing and parse_version(existing[0][1]) > parse_version(version):
        raise Error("%s is older than %s, the newest version in %s"
                    % (version, existing[0][1], CHANGELOG))
    if not lines or lines[0] != TITLE:
        raise Error("%s does not start with '%s'" % (CHANGELOG, TITLE))
    entries = valid_entries(repo)
    block = ["## [%s] %s" % (version, date), ""] + render_body(entries)
    write_changelog(repo, insert_block(lines, block, version))
    remove_entries(repo, [name for name, _ in entries])
    if in_git_work_tree(repo):
        git(repo, "add", "--", CHANGELOG)


def consumed_entries(repo, ref, version):
    """The entry files on this branch which the <version> release consumed.

    These are the entry files deleted on the release side between the merge
    base and the commit which first wrote the '## [<version>]' heading: the
    entries folded into the block, including those of fixes cherry-picked to
    the release branch after it was cut. Deletions after that commit belong to
    later releases. Files still present at ref were not consumed."""
    base = git(repo, "merge-base", "HEAD", ref, check=False).stdout.strip()
    if not base:
        raise Error("HEAD and %s have no common ancestor" % ref)
    log = git(repo, "log", "--reverse", "--format=%H", "-S## [%s]" % version,
              "%s..%s" % (base, ref), "--", CHANGELOG).stdout.split()
    if not log:
        return []
    deleted = git(repo, "log", "--diff-filter=D", "--name-only", "--format=",
                  "%s..%s" % (base, log[0]), "--", ENTRY_DIR + "/").stdout.split()
    at_ref = git(repo, "ls-tree", "--name-only", ref, ENTRY_DIR + "/").stdout.split()
    present = set(entry_names(repo))
    names = set()
    for path in deleted:
        name = path[len(ENTRY_DIR) + 1:]
        if path.startswith(ENTRY_DIR + "/") and name in present and path not in at_ref:
            names.add(name)
    return sorted(names)


def cmd_import(args):
    repo, ref, version = args.repo, args.ref, args.version
    if is_prerelease(version):
        raise Error("%s is a pre-release; pre-releases are not brought to master"
                    % version)
    if not in_git_work_tree(repo):
        raise Error("%s is not a git work tree" % repo)
    git(repo, "rev-parse", "--verify", "%s^{commit}" % ref)
    theirs = git(repo, "show", "%s:%s" % (ref, CHANGELOG)).stdout.split("\n")
    block = find_block(theirs, version)
    if block is None:
        raise Error("%s:%s has no block for %s" % (ref, CHANGELOG, version))
    lines = read_changelog_text(repo).split("\n")
    if find_block(lines, version) is not None:
        raise Error("%s already has a block for %s" % (CHANGELOG, version))
    write_changelog(repo, insert_block(lines, block, version))
    git(repo, "add", "--", CHANGELOG)
    if parse_version(version)[2] != 0:
        # A fix in a patch release stays in changelog.d/ on master: someone
        # upgrading from the previous minor to the next one needs to see it.
        print("%s is a patch release; no entry files removed" % version)
        return
    remove_entries(repo, consumed_entries(repo, ref, version))


def cmd_notes(args):
    if args.pending:
        body = render_body(valid_entries(args.repo))
    else:
        block = find_block(read_changelog_text(args.repo).split("\n"), args.version)
        if block is None:
            raise Error("%s has no block for %s" % (CHANGELOG, args.version))
        body = trim(block[1:])
    sys.stdout.write("\n".join(body) + "\n")


def cmd_check(args):
    entries, errors = read_entries(args.repo)
    lines = read_changelog_text(args.repo).split("\n")
    errors += check_changelog(lines)
    if errors:
        for e in errors:
            print(e, file=sys.stderr)
        return 1
    print("%d changelog entries and %d %s versions are valid"
          % (len(entries), len(headings(lines)), CHANGELOG))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Fold changelog.d/ entries into CHANGELOG.md, see changelog.d/00README.md.")
    parser.add_argument("--repo", default=SDK_DIR,
                        help="repository root (default: %(default)s)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("fold", help="build the block for a release from changelog.d/")
    p.add_argument("version")
    p.add_argument("--date", help="release date, YYYY-MM-DD (default: today, UTC)")
    p.set_defaults(func=cmd_fold)

    p = sub.add_parser("import", help="bring a released block from a release branch")
    p.add_argument("ref")
    p.add_argument("version")
    p.set_defaults(func=cmd_import)

    p = sub.add_parser("notes", help="print release notes")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("version", nargs="?")
    g.add_argument("--pending", action="store_true",
                   help="notes for the entries in changelog.d/")
    p.set_defaults(func=cmd_notes)

    p = sub.add_parser("check", help="validate changelog.d/ entries and CHANGELOG.md")
    p.set_defaults(func=cmd_check)

    args = parser.parse_args(argv)
    args.repo = os.path.abspath(args.repo)
    try:
        return args.func(args) or 0
    except (Error, ValueError) as e:
        print("changelog.py: error: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
