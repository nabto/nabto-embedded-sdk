#!/usr/bin/env python3
#
# Tests for changelog.py. Run with: python3 build-scripts/test_changelog.py
#
# The commands are run as a subprocess against repositories in temporary
# directories. The Replay tests repeat the 5.16.0 release on this repository's
# history and are skipped when those commits are not available, e.g. in a
# shallow clone.
#
# Only the python standard library is used.

import datetime
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "changelog.py")
SDK_DIR = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import changelog  # noqa: E402

GIT_ENV = dict(os.environ,
               GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@example.com",
               GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@example.com",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

BASE_CHANGELOG = """# Changelog

## [5.15.1] 2026-09-01

### Bug fixes
 * Old fix.

## [5.15.0] 2026-05-12

### Added
 * Old feature.

## [5.7.0] - 2021-09-21

### Added
 * Ancient feature.
"""


def run(repo, *args):
    return subprocess.run([sys.executable, SCRIPT, "--repo", repo] + list(args),
                          capture_output=True, text=True)


def git(repo, *args):
    return subprocess.run(["git"] + list(args), cwd=repo, env=GIT_ENV, check=True,
                          capture_output=True, text=True).stdout


class RepoTestCase(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(prefix="changelog-test-")
        self.addCleanup(shutil.rmtree, self.repo)
        os.mkdir(os.path.join(self.repo, "changelog.d"))
        self.write("changelog.d/00README.md", "# changelog.d\n\n### Added\n * example\n")
        self.write("CHANGELOG.md", BASE_CHANGELOG)

    def write(self, rel, text):
        with open(os.path.join(self.repo, rel), "w", encoding="utf-8") as f:
            f.write(text)

    def read(self, rel):
        with open(os.path.join(self.repo, rel), encoding="utf-8") as f:
            return f.read()

    def entry(self, name, text):
        self.write("changelog.d/" + name, text)

    def entries(self):
        return sorted(os.listdir(os.path.join(self.repo, "changelog.d")))

    def ok(self, *args):
        p = run(self.repo, *args)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def fails(self, *args):
        p = run(self.repo, *args)
        self.assertNotEqual(p.returncode, 0, p.stdout)
        return p.stderr


class VersionTest(unittest.TestCase):
    def test_order(self):
        order = ["5.0", "5.1.1", "5.15.1", "5.15.2", "5.16.0-alpha", "5.16.0-rc.0",
                 "5.16.0-rc.1", "5.16.0-rc.10", "5.16.0-rc.10.1", "5.16.0", "5.16.1",
                 "5.17.0", "10.0.0"]
        keys = [changelog.parse_version(v) for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))
        self.assertEqual(changelog.parse_version("5.1"), changelog.parse_version("5.1.0"))

    def test_invalid(self):
        for v in ["", "5", "v5.16.0", "5.16.0 ", "5.x.0"]:
            with self.assertRaises(changelog.Error):
                changelog.parse_version(v)


class FoldTest(RepoTestCase):
    def test_fold(self):
        self.entry("b.md", "### Bug fixes\n * Fix B.\n   Continued.\n\n"
                           "### Added\n * Feature B.\n * * Detail of B.\n")
        self.entry("a.md", "\n### Security\n * Security A.\n\n### Added\n * Feature A.")
        out = self.ok("fold", "5.16.0", "--date", "2026-12-09")
        self.assertEqual(out, "removed changelog.d/a.md\nremoved changelog.d/b.md\n")
        self.assertEqual(self.read("CHANGELOG.md"), BASE_CHANGELOG.replace(
            "# Changelog\n\n",
            "# Changelog\n\n"
            "## [5.16.0] 2026-12-09\n\n"
            "### Added\n * Feature A.\n * Feature B.\n * * Detail of B.\n\n"
            "### Bug fixes\n * Fix B.\n   Continued.\n\n"
            "### Security\n * Security A.\n\n", 1))
        self.assertEqual(self.entries(), ["00README.md"])
        self.ok("check")

    def test_default_date_is_today_utc(self):
        self.entry("a.md", "### Added\n * A.\n")
        self.ok("fold", "5.16.0")
        today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        self.assertIn("## [5.16.0] %s\n" % today, self.read("CHANGELOG.md"))

    def test_fold_into_empty_changelog(self):
        self.write("CHANGELOG.md", "# Changelog\n")
        self.entry("a.md", "### Added\n * A.\n")
        self.ok("fold", "1.0.0", "--date", "2026-01-02")
        self.assertEqual(self.read("CHANGELOG.md"),
                         "# Changelog\n\n## [1.0.0] 2026-01-02\n\n### Added\n * A.\n")

    def test_git_rm(self):
        self.entry("a.md", "### Added\n * A.\n")
        self.entry("untracked.md", "### Added\n * U.\n")
        git(self.repo, "init", "-q", "-b", "master")
        git(self.repo, "add", "CHANGELOG.md", "changelog.d/00README.md", "changelog.d/a.md")
        git(self.repo, "commit", "-q", "-m", "init")
        self.ok("fold", "5.16.0", "--date", "2026-12-09")
        status = git(self.repo, "status", "--porcelain").splitlines()
        self.assertEqual(sorted(status), ["D  changelog.d/a.md", "M  CHANGELOG.md"])
        self.assertEqual(self.entries(), ["00README.md"])

    def assert_unchanged(self, entries):
        self.assertEqual(self.read("CHANGELOG.md"), BASE_CHANGELOG)
        self.assertEqual(self.entries(), entries)

    def test_no_entries(self):
        self.assertIn("no entries", self.fails("fold", "5.16.0"))
        self.assert_unchanged(["00README.md"])

    def test_block_exists(self):
        self.entry("a.md", "### Added\n * A.\n")
        self.assertIn("already has a block", self.fails("fold", "5.15.1"))
        self.assert_unchanged(["00README.md", "a.md"])

    def test_older_than_newest(self):
        self.entry("a.md", "### Added\n * A.\n")
        self.assertIn("older than 5.15.1", self.fails("fold", "5.14.2"))
        self.assert_unchanged(["00README.md", "a.md"])

    def test_prerelease_refused(self):
        self.entry("a.md", "### Added\n * A.\n")
        self.assertIn("notes --pending", self.fails("fold", "5.16.0-rc.0"))
        self.assert_unchanged(["00README.md", "a.md"])

    def test_invalid_entry(self):
        self.entry("a.md", "### Added\n * A.\n")
        self.entry("b.md", "### Fixed\n * B.\n")
        self.assertIn("changelog.d/b.md:1: unknown heading", self.fails("fold", "5.16.0"))
        self.assert_unchanged(["00README.md", "a.md", "b.md"])

    def test_invalid_date(self):
        self.entry("a.md", "### Added\n * A.\n")
        self.fails("fold", "5.16.0", "--date", "2026-13-01")
        self.fails("fold", "5.16.0", "--date", "9.12.2026")
        self.assert_unchanged(["00README.md", "a.md"])


class NotesTest(RepoTestCase):
    def test_version(self):
        self.assertEqual(self.ok("notes", "5.15.0"), "### Added\n * Old feature.\n")
        self.assertEqual(self.ok("notes", "5.7.0"), "### Added\n * Ancient feature.\n")

    def test_missing_version(self):
        self.assertIn("no block for 5.14.0", self.fails("notes", "5.14.0"))

    def test_pending(self):
        self.entry("b.md", "### Bug fixes\n * Fix B.\n")
        self.entry("a.md", "### Added\n * A.\n")
        self.assertEqual(self.ok("notes", "--pending"),
                         "### Added\n * A.\n\n### Bug fixes\n * Fix B.\n")
        self.assertEqual(self.read("CHANGELOG.md"), BASE_CHANGELOG)
        self.assertEqual(self.entries(), ["00README.md", "a.md", "b.md"])
        # notes --pending prints the body fold writes.
        self.ok("fold", "5.16.0", "--date", "2026-12-09")
        self.assertEqual(self.ok("notes", "5.16.0"),
                         "### Added\n * A.\n\n### Bug fixes\n * Fix B.\n")

    def test_pending_without_entries(self):
        self.assertIn("no entries", self.fails("notes", "--pending"))

    def test_usage(self):
        self.assertEqual(run(self.repo, "notes").returncode, 2)
        self.assertEqual(run(self.repo, "notes", "5.15.0", "--pending").returncode, 2)


class CheckTest(RepoTestCase):
    def assert_check(self, *messages):
        err = self.fails("check")
        for m in messages:
            self.assertIn(m, err)

    def test_valid(self):
        # The order of the sections inside one entry does not matter.
        self.entry("a.md", "### Security\n * S.\n\n### Bug fixes\n * F.\n   more.\n")
        self.assertIn("1 changelog entries and 3 CHANGELOG.md versions are valid",
                      self.ok("check"))

    def test_entry_errors(self):
        self.entry("a.md", "### Fixed\n * A.\n")
        self.entry("b.md", "### Added\n * B.\n### Added\n * B2.\n")
        self.entry("c.md", "### Added\n\n### Bug fixes\n * C.\n")
        self.entry("d.md", "Intro text\n### Added\n * D.\n")
        self.entry("e.md", "### Added\n- E.\n")
        self.entry("f.md", "### Added\n * F.\nNot indented.\n")
        self.entry("g.md", "\n\n")
        self.entry("h.txt", "### Added\n * H.\n")
        self.entry("i.md", "## Added\n * I.\n")
        self.assert_check(
            "changelog.d/a.md:1: unknown heading '### Fixed'",
            "changelog.d/b.md:3: section '### Added' appears twice",
            "changelog.d/c.md:1: section '### Added' is empty",
            "changelog.d/d.md:1: text before the first",
            "changelog.d/e.md:2: a section starts with a bullet",
            "changelog.d/f.md:3: line is not part of a bullet",
            "changelog.d/g.md:1: entry is empty",
            "changelog.d/h.txt:1: entry files are named <name>.md",
            "changelog.d/i.md:1: unknown heading '## Added'")

    def test_changelog_errors(self):
        self.write("CHANGELOG.md", "# Change log\n\n## [5.1.0] 2020-01-01\n\n"
                   "## [5.2.0] 2020-02-01\n\n## [5.1] 2020-01-01\n\n## 5.0.0\n\n"
                   "## [five] 2019-01-01\n")
        self.assert_check(
            "CHANGELOG.md:1: the first line must be '# Changelog'",
            "CHANGELOG.md:5: 5.1.0 is above it at line 3",
            "CHANGELOG.md:7: version 5.1 already at line 3",
            "CHANGELOG.md:9: heading is not",
            "CHANGELOG.md:11: not a version: 'five'")

    def test_no_versions(self):
        self.write("CHANGELOG.md", "# Changelog\n")
        self.assert_check("no '## [<version>]' headings")


class ImportTest(RepoTestCase):
    """master and releases/5.16 in a git repository:

    * a.md, b.md are on master when releases/5.16 is cut.
    * c.md is added to master after the cut and cherry-picked to the release
      branch before 5.16.0.
    * d.md is only on master.
    * 5.16.0 is folded on the release branch.
    * e.md is added to master and cherry-picked for 5.16.1, which is folded.
    """

    def setUp(self):
        super().setUp()
        r = self.repo
        git(r, "init", "-q", "-b", "master")
        self.entry("a.md", "### Added\n * A.\n")
        self.entry("b.md", "### Bug fixes\n * B.\n")
        git(r, "add", ".")
        git(r, "commit", "-q", "-m", "a, b")
        git(r, "branch", "releases/5.16")
        self.commit_entry("c.md", "### Bug fixes\n * C.\n")
        self.commit_entry("d.md", "### Added\n * D.\n")
        git(r, "checkout", "-q", "releases/5.16")
        self.commit_entry("c.md", "### Bug fixes\n * C.\n")
        self.ok("fold", "5.16.0", "--date", "2026-12-09")
        git(r, "commit", "-q", "-m", "changelog for 5.16.0")
        self.commit_entry("e.md", "### Bug fixes\n * E.\n")
        self.ok("fold", "5.16.1", "--date", "2026-12-20")
        git(r, "commit", "-q", "-m", "changelog for 5.16.1")
        git(r, "checkout", "-q", "master")
        self.commit_entry("e.md", "### Bug fixes\n * E.\n")
        self.release = git(r, "show", "releases/5.16:CHANGELOG.md")

    def commit_entry(self, name, text):
        self.entry(name, text)
        git(self.repo, "add", "changelog.d/" + name)
        git(self.repo, "commit", "-q", "-m", name)

    def block(self, version):
        lines = changelog.find_block(self.release.split("\n"), version)
        return "\n".join(lines) + "\n\n"

    def test_minor(self):
        out = self.ok("import", "releases/5.16", "5.16.0")
        self.assertEqual(out, "removed changelog.d/a.md\nremoved changelog.d/b.md\n"
                              "removed changelog.d/c.md\n")
        # d.md was never released; e.md was released after 5.16.0, in 5.16.1.
        self.assertEqual(self.entries(), ["00README.md", "d.md", "e.md"])
        self.assertEqual(self.read("CHANGELOG.md"), BASE_CHANGELOG.replace(
            "# Changelog\n\n", "# Changelog\n\n" + self.block("5.16.0"), 1))
        status = git(self.repo, "status", "--porcelain").splitlines()
        self.assertEqual(sorted(status), ["D  changelog.d/a.md", "D  changelog.d/b.md",
                                          "D  changelog.d/c.md", "M  CHANGELOG.md"])
        self.ok("check")

    def test_patch_removes_nothing(self):
        self.ok("import", "releases/5.16", "5.16.0")
        git(self.repo, "commit", "-q", "-m", "5.16.0")
        out = self.ok("import", "releases/5.16", "5.16.1")
        self.assertIn("no entry files removed", out)
        self.assertEqual(self.entries(), ["00README.md", "d.md", "e.md"])
        self.assertEqual(self.read("CHANGELOG.md"), BASE_CHANGELOG.replace(
            "# Changelog\n\n",
            "# Changelog\n\n" + self.block("5.16.1") + self.block("5.16.0"), 1))
        self.ok("check")

    def test_patch_of_older_minor_goes_in_version_order(self):
        self.ok("import", "releases/5.16", "5.16.0")
        git(self.repo, "commit", "-q", "-m", "5.16.0")
        git(self.repo, "checkout", "-q", "-b", "releases/5.15", "HEAD~4")
        self.write("CHANGELOG.md", BASE_CHANGELOG.replace(
            "# Changelog\n\n", "# Changelog\n\n## [5.15.2] 2026-12-21\n\n"
                               "### Bug fixes\n * E.\n\n", 1))
        git(self.repo, "commit", "-q", "-a", "-m", "changelog for 5.15.2")
        git(self.repo, "checkout", "-q", "master")
        self.ok("import", "releases/5.15", "5.15.2")
        text = self.read("CHANGELOG.md")
        self.assertLess(text.index("## [5.16.0]"), text.index("## [5.15.2]"))
        self.assertIn("## [5.15.2] 2026-12-21\n\n### Bug fixes\n * E.\n\n"
                      "## [5.15.1] 2026-09-01\n", text)
        self.assertEqual(self.entries(), ["00README.md", "d.md", "e.md"])
        self.ok("check")

    def test_block_exists(self):
        self.ok("import", "releases/5.16", "5.16.0")
        before = self.read("CHANGELOG.md")
        self.assertIn("already has a block", self.fails("import", "releases/5.16", "5.16.0"))
        self.assertEqual(self.read("CHANGELOG.md"), before)

    def test_errors(self):
        self.assertIn("no block for 5.16.2",
                      self.fails("import", "releases/5.16", "5.16.2"))
        self.assertIn("pre-release", self.fails("import", "releases/5.16", "5.16.0-rc.0"))
        self.assertIn("failed", self.fails("import", "no-such-ref", "5.16.0"))
        self.assertEqual(self.read("CHANGELOG.md"), BASE_CHANGELOG)
        self.assertEqual(self.entries(), ["00README.md", "a.md", "b.md", "c.md",
                                          "d.md", "e.md"])

    def test_not_a_git_repo(self):
        shutil.rmtree(os.path.join(self.repo, ".git"))
        self.assertIn("not a git work tree", self.fails("import", "releases/5.16", "5.16.0"))


# The 5.16.0 release, made by hand: 6128b116 folded the entries on the release
# branch as 5.16.0-rc.0, the block was renamed to 5.16.0 (77543da9, tip of
# releases/5.16 is 74eb1c96), and 14c54b78 brought it to master.
FOLD_BASE = "6128b116^"
FOLD_COMMIT = "6128b116"
RELEASE_TIP = "74eb1c96"
IMPORT_COMMIT = "14c54b78"
# The hand-made fold added this bullet, which has no entry file.
HAND_ADDED = (" * Fixed a busy spin in the event queue thread on 32 bit platforms. The "
              "absolute deadline given to `pthread_cond_timedwait` was narrowed to `long` "
              "before being divided, which on a 32 bit target placed it in 1970. Every "
              "timed wait then returned `ETIMEDOUT` immediately and an idle device "
              "consumed a full CPU core.\n")


def have_commits(*commits):
    for c in commits:
        p = subprocess.run(["git", "cat-file", "-e", c + "^{commit}"], cwd=SDK_DIR,
                           capture_output=True)
        if p.returncode != 0:
            return False
    return True


@unittest.skipUnless(have_commits(FOLD_COMMIT, RELEASE_TIP, IMPORT_COMMIT),
                     "the 5.16.0 release commits are not available")
class ReplayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="changelog-replay-")
        self.addCleanup(shutil.rmtree, self.tmp)

    def sdk_git(self, *args):
        return git(SDK_DIR, *args)

    def removed(self, base, commit):
        return "".join("removed %s\n" % p for p in sorted(self.sdk_git(
            "diff", "--name-only", "--diff-filter=D", base, commit).split()))

    def test_fold_5_16_0(self):
        archive = subprocess.run(["git", "archive", FOLD_BASE], cwd=SDK_DIR,
                                 capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", self.tmp], input=archive, check=True)
        p = run(self.tmp, "fold", "5.16.0", "--date", "2026-12-09")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual("".join(sorted(p.stdout.splitlines(True))),
                         self.removed(FOLD_BASE, FOLD_COMMIT))
        with open(os.path.join(self.tmp, "CHANGELOG.md"), encoding="utf-8") as f:
            ours = f.read()
        released = self.sdk_git("show", RELEASE_TIP + ":CHANGELOG.md")
        # The bullet is also in the 5.15.1 and 5.14.1 blocks, where it belongs.
        self.assertLess(released.index(HAND_ADDED), released.index("## [5.15.1]"))
        self.assertEqual(ours, released.replace(HAND_ADDED, "", 1))

    def test_import_5_16_0(self):
        subprocess.run(["git", "clone", "-q", "--shared", "--no-checkout", SDK_DIR,
                        self.tmp], check=True, env=GIT_ENV)
        git(self.tmp, "checkout", "-q", "--detach", IMPORT_COMMIT + "^")
        p = run(self.tmp, "import", RELEASE_TIP, "5.16.0")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual("".join(sorted(p.stdout.splitlines(True))),
                         self.removed(IMPORT_COMMIT + "^", IMPORT_COMMIT))
        with open(os.path.join(self.tmp, "CHANGELOG.md"), encoding="utf-8") as f:
            self.assertEqual(f.read(), self.sdk_git("show", IMPORT_COMMIT + ":CHANGELOG.md"))


if __name__ == "__main__":
    unittest.main()
