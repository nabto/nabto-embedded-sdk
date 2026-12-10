# Branches

The current version of this file is the one on `master`:
[BRANCHES.md](https://github.com/nabto/nabto-embedded-sdk/blob/master/BRANCHES.md).
A copy on a release branch or in a source bundle shows the branches as they
were when that branch was made.

Integrate against a release branch, not `master`. Support periods follow the
[Nabto security and support
policy](https://www.nabto.com/docs/developer/systems/security-support.html).

| Branch          | Patched until |
|-----------------|---------------|
| `releases/5.16` | —             |

"Patched until" is the last day a branch receives security patches, or — while
no end date has been set. The current minor release receives security patches;
the previous one receives them for twelve months after the next minor was
published; older ones receive nothing. When a minor is released, its branch is
added to the table with — and the previous branch gets its end date.

5.15 and 5.14 are the exception: they receive no further releases. 5.16.0 fixed
a large number of security issues, and those fixes are not backported. Use 5.16
instead; the last releases of the older branches are `v5.15.1` and `v5.14.1`.

`master` is not a release branch. The releases of each branch are listed on the
[releases page](https://github.com/nabto/nabto-embedded-sdk/releases).

The table is read by `build-scripts/backport.py`, which accepts no other
values in it.
