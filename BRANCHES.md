# Branches

Integrate against a release branch, not `master`. Support periods follow the
[Nabto security and support
policy](https://www.nabto.com/docs/developer/systems/security-support.html).

| Branch | Latest release | Patched until |
|--------|----------------|---------------|
| `releases/5.16` | `v5.16.0` | Twelve months after 5.17 is released |
| `5.15` | `v5.15.1` | 2027-12-09 |
| `5.14` | `v5.14.1` | 2027-05-12 |
| `master` | — | Not a release branch |

The current minor release receives security patches; the previous one receives
them for twelve months after the next minor was published; older ones receive
nothing.
