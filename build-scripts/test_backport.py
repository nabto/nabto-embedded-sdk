#!/usr/bin/env python3
#
# Tests for backport.py. Run directly: python3 build-scripts/test_backport.py

import datetime
import json
import os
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
