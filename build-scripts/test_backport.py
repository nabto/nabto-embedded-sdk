#!/usr/bin/env python3
#
# Tests for backport.py. Run directly: python3 build-scripts/test_backport.py
# The commit tests build small git repositories in a temporary directory, so
# git has to be installed.

import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import backport  # noqa: E402

D = datetime.date

TABLE = """# Branches

Some text.

| Branch          | Patched until |
|-----------------|---------------|
| `releases/5.16` | \u2014             |
| `5.15`          | 2027-12-09    |
| `5.14`          | 2027-05-12    |

The current minor release receives security patches.
"""


def patched(text, today):
    return backport.patched_branches(
        backport.parse_branches_table(text), today)


class BranchesTest(unittest.TestCase):
    def test_today(self):
        self.assertEqual(patched(TABLE, D(2026, 12, 10)),
                         ["releases/5.16", "5.15", "5.14"])

    def test_end_date_is_inclusive(self):
        self.assertEqual(patched(TABLE, D(2027, 5, 12)),
                         ["releases/5.16", "5.15", "5.14"])
        self.assertEqual(patched(TABLE, D(2027, 5, 13)),
                         ["releases/5.16", "5.15"])
        self.assertEqual(patched(TABLE, D(2027, 12, 10)), ["releases/5.16"])

    def test_latest(self):
        rows = backport.parse_branches_table(TABLE)
        self.assertEqual(backport.latest_branch(rows, D(2026, 12, 10)),
                         "releases/5.16")

    def test_latest_is_the_highest_version_not_the_first_row(self):
        text = ("| Branch | Patched until |\n|---|---|\n"
                "| `releases/5.9` | 2028-06-01 |\n"
                "| `releases/5.10` | \u2014 |\n"
                "| `releases/6.0` | 2027-01-01 |\n")
        rows = backport.parse_branches_table(text)
        # 6.0 while it is patched, then 5.10, which is newer than 5.9.
        self.assertEqual(backport.latest_branch(rows, D(2027, 1, 1)),
                         "releases/6.0")
        self.assertEqual(backport.latest_branch(rows, D(2027, 1, 2)),
                         "releases/5.10")

    def test_latest_without_patched_branch(self):
        text = ("| Branch | Patched until |\n|---|---|\n"
                "| `releases/5.16` | 2027-01-01 |\n")
        rows = backport.parse_branches_table(text)
        with self.assertRaisesRegex(backport.BackportError, "no branch"):
            backport.latest_branch(rows, D(2028, 1, 1))

    def test_no_end_date_never_ends(self):
        self.assertEqual(patched(TABLE, D(2099, 1, 1)), ["releases/5.16"])

    def test_table_without_padding(self):
        text = ("| Branch | Patched until |\n|---|---|\n"
                "| `releases/5.17` | \u2014 |\n"
                "| `releases/5.16` | 2028-06-01 |\n")
        self.assertEqual(patched(text, D(2028, 6, 1)),
                         ["releases/5.17", "releases/5.16"])
        self.assertEqual(patched(text, D(2028, 6, 2)), ["releases/5.17"])

    def test_real_file_parses(self):
        path = os.path.join(backport.SDK_DIR, "BRANCHES.md")
        with open(path, encoding="utf-8") as fh:
            rows = backport.parse_branches_table(fh.read())
        # The newest release branch is listed and has no end date yet.
        self.assertIn(None, [end for _, end in rows])
        self.assertTrue(backport.patched_branches(rows, D.today()))

    def test_text_instead_of_date(self):
        for cell in ("until further notice", "-", "",
                     "Twelve months after 5.17 is released"):
            text = TABLE.replace("2027-12-09", cell)
            with self.assertRaisesRegex(backport.BackportError,
                                        "YYYY-MM-DD"):
                patched(text, D(2026, 12, 10))

    def test_invalid_date(self):
        text = TABLE.replace("2027-12-09", "2027-13-09")
        with self.assertRaisesRegex(backport.BackportError, "YYYY-MM-DD"):
            patched(text, D(2026, 12, 10))

    def test_no_table(self):
        with self.assertRaisesRegex(backport.BackportError, "no table"):
            backport.parse_branches_table("# Branches\n\nnothing\n")

    def test_old_three_column_table(self):
        text = ("| Branch | Latest release | Patched until |\n|--|--|--|\n"
                "| `releases/5.16` | `v5.16.0` | 2028-01-01 |\n")
        with self.assertRaisesRegex(backport.BackportError, "no table"):
            backport.parse_branches_table(text)

    def test_empty_table(self):
        text = "| Branch | Patched until |\n|---|---|\n\ntext\n"
        with self.assertRaisesRegex(backport.BackportError, "no rows"):
            backport.parse_branches_table(text)

    def test_bad_branch_cell(self):
        for cell in ("5.14", "`master`", "`feature`"):
            text = TABLE.replace("`5.14`", cell)
            with self.assertRaisesRegex(backport.BackportError,
                                        "branch cell"):
                backport.parse_branches_table(text)

    def test_wrong_cell_count(self):
        text = TABLE.replace("| 2027-05-12    |", "| `v5.14.1` | 2027-05-12 |")
        with self.assertRaisesRegex(backport.BackportError, "2 cells"):
            backport.parse_branches_table(text)


class ClassifyTest(unittest.TestCase):
    def test_merge(self):
        self.assertEqual(backport.classify(["a", "h"], "h", [], []), "merge")

    def test_merge_wrong_head(self):
        with self.assertRaises(backport.BackportError):
            backport.classify(["a", "x"], "h", [], [])

    def test_rebase(self):
        self.assertEqual(
            backport.classify(["a"], "h", ["m1", "m2"], ["m1", "m2"]),
            "rebase")

    def test_squash(self):
        self.assertEqual(
            backport.classify(["a"], "h", ["m1", "m2"], ["x", "m2"]),
            "squash")


def run(cwd, *args, env=None):
    return subprocess.run(args, cwd=cwd, check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env).stdout.strip()


class CommitsTest(unittest.TestCase):
    """Simulates the three ways GitHub merges a pull request."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.env = dict(os.environ,
                        GIT_AUTHOR_NAME="Author", GIT_AUTHOR_EMAIL="a@x",
                        GIT_COMMITTER_NAME="Committer",
                        GIT_COMMITTER_EMAIL="c@x",
                        GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q", "-b", "master")
        self.commit("base.txt", "base")
        # The pull request: two commits, the fix and its changelog entry.
        self.git("checkout", "-q", "-b", "pr")
        self.commit("fix.c", "fix")
        self.commit("changelog.d/fix.md", "entry")
        self.head = self.git("rev-parse", "HEAD")
        # master moves on meanwhile.
        self.git("checkout", "-q", "master")
        self.commit("other.txt", "other")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args, env=None):
        return run(self.dir, "git", *args, env=env or self.env)

    def commit(self, path, msg, date=None):
        full = os.path.join(self.dir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(msg + "\n")
        self.git("add", path)
        env = dict(self.env)
        if date:
            env["GIT_AUTHOR_DATE"] = date
        self.git("commit", "-q", "-m", msg, env=env)

    def commits(self, merge, count=2):
        return backport.pr_commits(merge, self.head, count, cwd=self.dir)

    def subjects(self, shas):
        return [self.git("log", "-1", "--format=%s", s) for s in shas]

    def test_merge_commit(self):
        self.git("merge", "-q", "--no-ff", "-m", "Merge pull request #1",
                 "pr")
        kind, shas = self.commits(self.git("rev-parse", "HEAD"))
        self.assertEqual(kind, "merge")
        self.assertEqual(self.subjects(shas), ["fix", "entry"])
        self.assertEqual(shas[-1], self.head)

    def test_merge_commit_with_master_merged_into_pr(self):
        self.git("checkout", "-q", "pr")
        self.git("merge", "-q", "--no-ff", "-m", "Merge master", "master")
        self.commit("fix2.c", "fix2")
        self.head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "master")
        self.git("merge", "-q", "--no-ff", "-m", "Merge pull request #1",
                 "pr")
        kind, shas = self.commits(self.git("rev-parse", "HEAD"), count=4)
        self.assertEqual(kind, "merge")
        self.assertEqual(self.subjects(shas), ["fix", "entry", "fix2"])

    def merge_master_into_pr(self, extra=None, conflict=False):
        self.git("checkout", "-q", "pr")
        if conflict:
            self.commit("other.txt", "pr side")
        if extra or conflict:
            self.git("merge", "-q", "--no-ff", "--no-commit", "-s", "ours",
                     "master")
            if conflict:
                self.commit_file("other.txt", "resolved")
            if extra:
                self.commit_file(extra, "validation")
            self.git("commit", "-q", "-m", "Merge master")
        else:
            self.git("merge", "-q", "--no-ff", "-m", "Merge master", "master")
        self.commit("fix2.c", "fix2")
        self.head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "master")

    def commit_file(self, path, text):
        with open(os.path.join(self.dir, path), "w") as fh:
            fh.write(text + "\n")
        self.git("add", path)

    def test_merge_commit_with_change_in_inner_merge(self):
        # A file added in the merge of master into the pull request is part
        # of the fix, and no commit to cherry-pick has it.
        self.merge_master_into_pr(extra="validate.c")
        self.git("merge", "-q", "--no-ff", "-m", "Merge pull request #1",
                 "pr")
        with self.assertRaisesRegex(backport.BackportError, "by hand"):
            self.commits(self.git("rev-parse", "HEAD"), count=4)

    def test_merge_commit_with_conflict_resolved_in_inner_merge(self):
        self.merge_master_into_pr(conflict=True)
        self.git("merge", "-q", "--no-ff", "-m", "Merge pull request #1",
                 "pr")
        with self.assertRaisesRegex(backport.BackportError, "by hand"):
            self.commits(self.git("rev-parse", "HEAD"), count=5)

    def test_squash_with_inner_merge(self):
        # The squash commit has the change the inner merge recorded.
        self.merge_master_into_pr(extra="validate.c")
        self.git("merge", "-q", "--squash", "pr")
        self.git("commit", "-q", "-m", "Fix it (#1)")
        merge = self.git("rev-parse", "HEAD")
        kind, shas = self.commits(merge, count=4)
        self.assertEqual(kind, "squash")
        self.assertEqual(shas, [merge])
        self.assertIn("validate.c", self.git(
            "show", "--name-only", "--format=", merge).split())

    def test_rebase_with_inner_merge(self):
        # A rebase merge leaves the inner merge out; the commits on master
        # are the three others, although the pull request counts four.
        self.merge_master_into_pr()
        for sha in self.git("rev-list", "--reverse", "--no-merges",
                            "master..pr").split():
            env = dict(self.env, GIT_COMMITTER_NAME="GitHub",
                       GIT_COMMITTER_DATE="2030-01-01T00:00:00")
            self.git("cherry-pick", sha, env=env)
        kind, shas = self.commits(self.git("rev-parse", "HEAD"), count=4)
        self.assertEqual(kind, "rebase")
        self.assertEqual(self.subjects(shas), ["fix", "entry", "fix2"])
        self.assertEqual(shas[-1], self.git("rev-parse", "HEAD"))

    def test_rebase(self):
        # A GitHub rebase merge keeps author, author date and message, and
        # makes new commits with a new committer and date.
        for sha in self.git("rev-list", "--reverse", "master..pr").split():
            env = dict(self.env, GIT_COMMITTER_NAME="GitHub",
                       GIT_COMMITTER_DATE="2030-01-01T00:00:00")
            self.git("cherry-pick", sha, env=env)
        kind, shas = self.commits(self.git("rev-parse", "HEAD"))
        self.assertEqual(kind, "rebase")
        self.assertEqual(self.subjects(shas), ["fix", "entry"])
        self.assertNotIn(self.head, shas)
        self.assertEqual(shas[-1], self.git("rev-parse", "HEAD"))

    def test_squash(self):
        self.git("merge", "-q", "--squash", "pr")
        self.git("commit", "-q", "-m", "Fix it (#1)\n\n* fix\n* entry")
        merge = self.git("rev-parse", "HEAD")
        kind, shas = self.commits(merge)
        self.assertEqual(kind, "squash")
        self.assertEqual(shas, [merge])

    def test_squash_single_commit(self):
        self.git("checkout", "-q", "-b", "pr1", "master")
        self.commit("one.c", "one")
        self.head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "master")
        self.git("merge", "-q", "--squash", "pr1")
        self.git("commit", "-q", "-m", "one (#2)")
        merge = self.git("rev-parse", "HEAD")
        kind, shas = self.commits(merge, count=1)
        self.assertEqual(shas, [merge])

    def test_cherry_pick_of_result_applies(self):
        # The commits found for a merge-commit PR applied to an older branch
        # reproduce the PR's change.
        base = self.git("rev-list", "--max-parents=0", "HEAD")
        self.git("merge", "-q", "--no-ff", "-m", "Merge pull request #1",
                 "pr")
        _, shas = self.commits(self.git("rev-parse", "HEAD"))
        self.git("checkout", "-q", "-b", "releases/1.0", base)
        self.git("cherry-pick", "-x", *shas)
        self.assertEqual(
            self.git("diff", "--name-only", base, "HEAD").split(),
            ["changelog.d/fix.md", "fix.c"])
        self.assertIn("(cherry picked from commit %s)" % self.head,
                      self.git("log", "-1", "--format=%B"))


class TextTest(unittest.TestCase):
    def test_branch_name(self):
        self.assertEqual(backport.branch_name(381, "releases/5.16"),
                         "backport-381-to-releases-5.16")
        self.assertEqual(backport.branch_name(7, "5.15"),
                         "backport-7-to-5.15")

    def test_pr_body_names_the_label(self):
        self.assertIn("`backport-to-patched` label",
                      backport.pr_body(5, "releases/5.16", ["abc"], False,
                                       False))
        self.assertIn("`backport-to-latest` label",
                      backport.pr_body(5, "releases/5.16", ["abc"], False,
                                       False, backport.LATEST_LABEL))

    def test_pr_body(self):
        body = backport.pr_body(5, "5.14", ["abc"], True, True)
        self.assertIn("#5", body)
        self.assertIn("predates `changelog.d/`", body)
        self.assertIn("does not start CI", body)
        body = backport.pr_body(5, "releases/5.16", ["abc"], False, False)
        self.assertNotIn("predates", body)
        self.assertNotIn("does not start CI", body)

    def test_manual_comment(self):
        c = backport.manual_comment(5, "releases/5.16", ["a1", "b2"],
                                    "conflict", ["src/x.c"])
        self.assertTrue(c.startswith(backport.marker(5, "releases/5.16")))
        self.assertIn("git checkout -b backport-5-to-releases-5.16 "
                      "origin/releases/5.16", c)
        self.assertIn("git cherry-pick -x a1 b2", c)
        self.assertIn("`src/x.c`", c)
        c = backport.manual_comment(5, "5.15", ["a1"], "workflows", [])
        self.assertIn(".github/workflows/", c)


class SecurityCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.makedirs(os.path.join(self.tmp.name, "changelog.d"))
        self.write("changelog.d/sec.md",
                   "### Security\n * Fixed an overflow.\n")
        self.write("changelog.d/bug.md", "### Bug fixes\n * Fixed a bug.\n")
        self.write("changelog.d/00README.md", "### Security\n")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, text):
        with open(os.path.join(self.tmp.name, path), "w") as fh:
            fh.write(text)

    def check(self, files, labels):
        return backport.security_check(files, labels, self.tmp.name)

    def test_latest_label_does_not_satisfy(self):
        # A security fix is owed to every patched branch.
        self.assertIsNotNone(self.check(["changelog.d/sec.md"],
                                        ["backport-to-latest"]))

    def test_security_entry_without_label_fails(self):
        msg = self.check(["src/a.c", "changelog.d/sec.md"], [])
        self.assertIn("changelog.d/sec.md", msg)
        self.assertIn("backport-to-patched", msg)
        self.assertIn("no-backport", msg)

    def test_labels_satisfy(self):
        self.assertIsNone(self.check(["changelog.d/sec.md"],
                                     ["backport-to-patched"]))
        self.assertIsNone(self.check(["changelog.d/sec.md"],
                                     ["no-backport", "other"]))

    def test_both_labels_fail(self):
        self.assertIn("both", self.check(
            ["changelog.d/sec.md"], ["backport-to-patched", "no-backport"]))

    def test_other_entries_pass(self):
        self.assertIsNone(self.check(
            ["changelog.d/bug.md", "changelog.d/00README.md",
             "changelog.d/missing.md"], []))

    def test_main_exit_code(self):
        root = self.tmp.name
        self.assertEqual(backport.main(
            ["security-check", "--labels-json", "[]", "--root", root,
             "changelog.d/sec.md"]), 1)
        self.assertEqual(backport.main(
            ["security-check", "--labels-json",
             json.dumps(["no-backport"]), "--root", root,
             "changelog.d/sec.md"]), 0)


if __name__ == "__main__":
    unittest.main()
