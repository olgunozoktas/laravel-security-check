# Idea: Keep the Tests and the Backlog Out of the Composer Package

Created: 2026-12-05 23:32:59
Priority: **P3** (install size and scanner noise for each user; no behaviour change)
GitHub Issue: [#50](https://github.com/olgunozoktas/laravel-security-check/issues/50)
Done: 2026-12-06 — `.gitattributes` export-ignore lines and tests/PackageArchiveTest.php (commit 617a658); the dist zip goes from 350,366 to 243,386 bytes (-30%) at the next tag.
Tags: infra, idea, go
Approved: 2026-12-06 (the owner's go)
Group: Packaging
Need: measured 2026-12-06 01:32 +0200: the repository has no `.gitattributes`, so the dist zip that Composer installs is `git archive --format=zip HEAD` = 345,423 bytes, with 84 of its 263 entries only for development (`tests/`, `docs/backlog/`, `docs/changes/`, `.github/`, `phpunit.xml`, agent files). The zip of the runtime files only is 243,227 bytes (-30%). `tests/` also holds sample code with `eval(`, `exec(` and secret-shaped strings, which secret and malware scanners can report in a user's `vendor/` folder.
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

Each app that installs `olgunozoktas/laravel-security-check` gets the whole repository in `vendor/`: the Pest tests and their fixtures, the backlog, the change notes and the CI workflow. A user needs none of them to run `php artisan security:check`. The test files hold vulnerable sample code on purpose (the checks must find it), so a scanner that reads `vendor/` (a host's malware scan, gitleaks, a secret scanner) can report false alarms in the user's app.

A `.gitattributes` file with `export-ignore` lines removes these paths from `git archive`, and so from the GitHub zip that Packagist gives to Composer. A git clone and `composer install --prefer-source` still get every file.

## Context and token budget

- Required context: `composer.json`, `README.md` (the documentation links), the list from `git archive HEAD | tar -t`
- Excluded context: `src/` (no code changes), `tests/` content (only its path matters)
- Estimated context pack: approximately 4k tokens, UTF-8 bytes / 4 over `composer.json` and the archive list (measured 2026-12-06)
- Estimated delivery budget: S, 1 loop cycle and 10k–20k total tokens
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [x] **Add `.gitattributes` with `export-ignore` lines.** Add `/tests`, `/docs/backlog`, `/docs/changes`, `/.github`, `/phpunit.xml`, `/AGENTS.md`, `/CLAUDE.md`, `/CONTRIBUTING.md`, `/.gitignore` and `/.gitattributes`. Keep `docs/*.md` (the README links to them), `src/`, `bin/`, `config/`, `resources/`, `LICENSE`, `README.md`, `CHANGELOG.md` and `SECURITY.md`.
  - Touchpoints: `.gitattributes` (new), `CHANGELOG.md` (one line under Unreleased).
  - Tests: one Pest test that runs `git archive HEAD` (with `--worktree-attributes`) and asserts that no path starts with `tests/`, `docs/backlog/` or `.github/`, and that `src/Check.php`, `bin/security-check` and `config/security-check.php` are in it.
  - Ship-it-fully: the next tag is the first smaller dist; Packagist needs no change.
- [x] **Check each README link.** Each link in `README.md` to a file in the repository must name a file that the archive keeps.

## Acceptance

- `git archive --format=zip HEAD | wc -c` gives less than 260,000 bytes (from 345,423).
- `git archive HEAD | tar -t | grep -cE '^(tests|docs/backlog|docs/changes|\.github)/'` gives `0`.
- The new Pest test passes, and it fails when one `export-ignore` line is removed.
- The owner sees a smaller `vendor/olgunozoktas/laravel-security-check/` folder (no `tests/`) after `composer update` in an app.

## Tradeoffs & risks

- A user who wants to read the tests must clone the repository (normal for Packagist packages).
- A path left out by mistake (for example `config/`) breaks the install: the test must list the runtime paths that must stay.
- `--prefer-source` installs are not changed.

## How to work on this

Work on a branch from `dev`. Read [`docs/backlog/done/P3-2026-12-05-233259-idea-export-ignore-dev-files.md`](P3-2026-12-05-233259-idea-export-ignore-dev-files.md), then write `.gitattributes`, then the Pest test (only on the owner's test request, or at the merge). Check with `git archive --format=zip HEAD | wc -c` before and after a commit (the archive reads the committed tree). Run only the new test: `vendor/bin/pest tests/<NewTest>.php`.
