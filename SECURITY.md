# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub:
[Report a vulnerability](https://github.com/nabto/nabto-embedded-sdk/security/advisories/new).
Please do not open a public issue, pull request or discussion for a suspected
vulnerability.

A useful report names the SDK version or commit, the affected component (core,
a platform module, IAM, an example application, ...), and how to reproduce the
problem, ideally with a proof of concept.

## Supported versions

Security fixes are made for the branches [BRANCHES.md](BRANCHES.md) lists as
patched. If you are on an older release, upgrade to one of those.

## What to expect

<!-- MAINTAINERS: confirm or replace before merging. No response time has been
agreed yet; if one is, state it here (e.g. "within N working days"). -->
**[TO BE CONFIRMED BY MAINTAINERS: response time]** We aim to acknowledge a
report promptly and to keep you informed while we investigate it.

 * We confirm whether the issue is a vulnerability, and work out with you which
   versions are affected.
 * Fixes for serious issues are developed privately and released for all
   patched branches at the same time, together with a GitHub Security Advisory
   and, where it applies, a CVE. We agree the disclosure date with you, and ask
   that you keep the issue confidential until then.
 * We credit you in the advisory, unless you prefer not to be named.

How we handle a fix internally is described in
[doc/security_fixes.md](doc/security_fixes.md).
