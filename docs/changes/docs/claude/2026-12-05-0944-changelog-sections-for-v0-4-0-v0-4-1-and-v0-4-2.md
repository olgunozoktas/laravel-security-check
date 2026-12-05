# CHANGELOG: sections for v0.4.0, v0.4.1 and v0.4.2

Date: 2026-12-05 09:44 +0200. Agent: claude.

- **What changed:** CHANGELOG.md had one [Unreleased] section that held the changes of v0.4.0, v0.4.1 and the next release. It now has [0.4.2] - 2026-12-05, [0.4.1] - 2026-12-04 and [0.4.0] - 2026-12-04 sections, split by the CHANGELOG at each tag (git show v0.4.0:CHANGELOG.md), and an empty [Unreleased]. No line is lost: 43 lines before, 43 after; only the two count headings changed.
- **The command:** `git show <tag>:CHANGELOG.md`
- **When to run it:** at each release: rename [Unreleased] to [x.y.z] - <date> in the release PR, before the tag
- **What it must never do:** never tag a release while its changes are still under [Unreleased]
