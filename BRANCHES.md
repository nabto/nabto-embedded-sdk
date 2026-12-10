# Branches

Integrate against a release branch, not `master`. Support periods follow the
[Nabto security and support
policy](https://www.nabto.com/docs/developer/systems/security-support.html).

| Branch          | Patched until |
|-----------------|---------------|
| `releases/5.16` | —             |
| `5.15`          | 2027-12-09    |
| `5.14`          | 2027-05-12    |

"Patched until" is the last day a branch receives security patches, or — while
no end date has been set. The current minor release receives security patches;
the previous one receives them for twelve months after the next minor was
published; older ones receive nothing. When a minor is released, its branch is
added to the table with — and the previous branch gets its end date.

`master` is not a release branch. The releases of each branch are listed on the
[releases page](https://github.com/nabto/nabto-embedded-sdk/releases).

The table is read by `build-scripts/backport.py`, which accepts no other
values in it.
