# Idea: Audit JavaScript Packages With pnpm, Yarn and Bun Lockfiles

Created: 2026-12-04 02:01:52
Priority: **P3** (a skipped check, with no message)
GitHub Issue: [#26](https://github.com/olgunozoktas/laravel-security-check/issues/26)
Done: 2026-12-05 — built with tests on branch `feat/js-audit-pnpm-yarn-bun` (PR to `dev`); ships in v0.4.2. The tests use fake binaries that print the documented JSON shape of each tool (npm, pnpm and Yarn may not run on the development host); `bun audit --json` gave `{}` on a project with no advisory.
Tags: back-end, security, idea, go
Approved: 2026-12-05 (the owner's go)
Group: Dependency checks
Need: measured 2026-12-04 02:00: `grep -n "exists('package-lock.json')" src/Checks/Dependencies/NpmAudit.php` gives line 21: `npm-audit` applies only when `package-lock.json` exists. An application with only `pnpm-lock.yaml`, `yarn.lock` or `bun.lock` gets no JavaScript advisory check and no Info line that says so. 0 of 5 local Laravel applications use another lockfile now (2 have no lockfile), so the need is for other users of the package.
Size: S
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

`npm-audit` (`src/Checks/Dependencies/NpmAudit.php`) runs `npm audit --omit=dev --json`. pnpm (`pnpm audit --prod --json`),
Yarn Berry (`yarn npm audit --environment production --json`) and Bun (`bun audit --json`, Bun 1.2.15+) have their own
audit commands with other JSON shapes. `dependency-lockfiles` already knows the four lockfile names.

## Context and token budget

- Required context: `src/Checks/Dependencies/NpmAudit.php`, `src/Checks/Dependencies/DependencyLockfiles.php`,
  `tests/DependencyChecksTest.php`.
- Excluded context: the code checks.
- Estimated context pack: approximately 4k tokens (estimated, the 3 files).
- Estimated delivery budget: S.

## Items

- [x] **Choose the tool by the lockfile** in `src/Checks/Dependencies/NpmAudit.php`: `package-lock.json` -> npm,
  `pnpm-lock.yaml` -> pnpm, `yarn.lock` -> yarn, `bun.lock`/`bun.lockb` -> bun.
- [x] **Parse each JSON shape** into the same finding (package, summary, range, severity).
- [x] **Give one Info finding** when the tool is not on the PATH, as npm does now.
- [x] **Add tests** with a fake binary on the PATH that prints a recorded JSON answer for each tool.

## Acceptance

- `vendor/bin/pest tests/DependencyChecksTest.php --filter audit` passes with one case for each lockfile.
- What the owner sees: `security:check` reports a vulnerable package in a pnpm, Yarn or Bun application.

## Tradeoffs & risks

- The audit JSON of pnpm, Yarn and Bun changes between major versions: keep a recorded answer for each in the tests.

## How to work on this

1. Record one JSON answer of each tool on a small project with a known advisory.
2. Change the check, write the tests, and run `vendor/bin/pest tests/DependencyChecksTest.php --filter audit`.
3. Add the README text and a CHANGELOG line.
