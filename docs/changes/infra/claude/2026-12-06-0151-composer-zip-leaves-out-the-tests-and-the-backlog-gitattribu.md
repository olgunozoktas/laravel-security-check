# Composer zip leaves out the tests and the backlog (.gitattributes export-ignore)

Date: 2026-12-06 01:51 +0200. Agent: claude.

- **What changed:** New .gitattributes with export-ignore for /.github, /docs/backlog, /docs/changes, /tests, /.gitattributes, /.gitignore, /AGENTS.md, /CLAUDE.md, /CONTRIBUTING.md and /phpunit.xml. tests/PackageArchiveTest.php reads git archive and checks both sides.
- **The command:** `vendor/bin/pest tests/PackageArchiveTest.php`
- **When to run it:** After a change to .gitattributes, composer.json bin or autoload, or a README link.
- **What it must never do:** Never export-ignore src/, bin/, config/, resources/, docs/*.md, LICENSE, README.md or composer.json.
