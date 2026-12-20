# `unescaped-blade` reports a fixed string with no variable in it

Created: 2026-12-19 20:58:41
Priority: **P3** (a false Medium finding on safe code; a workaround exists: `security-check.safe_raw_output`)
GitHub Issue: [#70](https://github.com/olgunozoktas/laravel-security-check/issues/70)
Tags: bug, back-end, security
Group: Code checks
Need: read from the code on `dev` (v0.4.5): `SAFE_INNER` in `src/Checks/Code/UnescapedBlade.php` knows helper calls and component bags, and no plain string. To reproduce: put the first shape under Context in a Blade view, then run `php artisan security:check --only=unescaped-blade`: it gives 1 Medium finding.
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

A Blade file cannot hold `<?xml … ?>` as plain text when PHP reads short tags, so a sitemap or a feed view prints that line as a fixed string:

```blade
{!! '<'.'?xml version="1.0" encoding="UTF-8"?'.'>' !!}
```

No part of it can come from a user, but the check reports "Unescaped output … if any part comes from a user, a script runs in every visitor's browser".

| Shape | Now | Expected |
|---|---|---|
| `{!! '<b>fixed</b>' !!}` | Medium | no finding |
| `{!! '<'.'?xml version="1.0"?'.'>' !!}` (fixed strings joined with `.`) | Medium | no finding |
| `{!! "<b>fixed</b>" !!}` (double quotes, no `$` in it) | Medium | no finding |
| `{!! "<b>$name</b>" !!}` or `{!! "<b>{$name}</b>" !!}` | Medium | Medium (keep) |
| `{!! '<b>'.$name.'</b>' !!}` | Medium | Medium (keep) |
| `{!! '<b>'.name().'</b>' !!}` | Medium | Medium (keep) |

## Context and token budget

- Required context: `src/Checks/Code/UnescapedBlade.php` and its tests (`grep -rln "unescaped-blade\|UnescapedBlade" tests`)
- Excluded context: the other checks, the formatters
- Estimated context pack: approximately 6k tokens (estimated, not measured)
- Estimated delivery budget: S, 1 loop cycle and 10k–20k total tokens
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [ ] **Skip an expression of fixed strings only.** In `checkFile()`, skip the finding when the whole expression is one or more string literals joined with `.`: a single-quoted literal (with `\\'` inside it allowed), or a double-quoted literal with no `$`. First look at what `bladeLines()` puts in place of a masked string; when the text is gone there, read the expression from the raw line.
  - Tests: each row of the table under Context.
- [ ] **Tell users.** Add a line under `## [Unreleased]` in `CHANGELOG.md`: `unescaped-blade` skips a fixed string.

## Acceptance

- `vendor/bin/pest --filter="fixed string"` passes, with a case for each row of the table (the new test name contains "fixed string").
- The old tests that name the check pass unchanged: `vendor/bin/pest tests/CodeChecksTest.php tests/CheckAccuracyTest.php`.
- The owner sees: `php artisan security:check --only=unescaped-blade` prints no finding for a sitemap view with the fixed XML line.

## Tradeoffs & risks

- A fixed string can hold a `<script>`. The author wrote it, so it is no injection, and the check is about data from a user.

## How to work on this

Start with [`docs/backlog/P3-2026-12-19-205841-unescaped-blade-reports-a-fixed-string.md`](P3-2026-12-19-205841-unescaped-blade-reports-a-fixed-string.md). A change to this package gets its tests: write them, run them, and break the new guard once. Before the push, check that no file, commit message or PR text holds a local path, a secret or the name of a private application, and open the PR to `dev`.
