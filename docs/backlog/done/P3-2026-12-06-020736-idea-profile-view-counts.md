# Idea: Show in --profile How Many Files Each Shared View Built, and Which Check Asked First

Created: 2026-12-06 02:07:36
Priority: **P3** (a measurement tool; it points the next speed work at the right check)
GitHub Issue: [#55](https://github.com/olgunozoktas/laravel-security-check/issues/55)
Tags: back-end, idea, go
Approved: 2026-12-06 (the owner's go)
Done: 2026-12-06 — `--profile` prints the read and view counts and the top 3 first askers; JSON `shared_files`; tests in `tests/ProfileSharedCountsTest.php` (PR to `dev`)
Group: Engine
Need: measured 2026-12-06 02:07 +0200 with `php bin/security-check <app> --offline --json` (one run each; `shared_ms` and `duration_ms` of the same run): on Laravel apps of 3,880, 2,551 and 3,100 files, `reads` + `tokenizer` are 2,149 of 4,317 ms (50%), 922 of 1,782 ms (52%) and 1,113 of 2,305 ms (48%). The machine had much swap in use, so the ms are high; the shares are the point. The profile does not say how many files each view built, or which check asked for it first, so it does not show which check gate to make tighter.
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

Since `--profile` prints `(file lists)`, `(file reads)` and `(tokenizer)` as their own lines, each check line holds only its own work. But about half of a scan (48–52%) is now in the two shared lines, and they do not say why. A check that asks for `phpCodeText()` of every PHP file starts the tokenizer for every file, also when a cheap `str_contains()` test could tell that the file has nothing for it. Only the counts show which check makes the tokenizer run for files that no other check needs.

## Context and token budget

- Required context: `src/SourceViews.php`, `src/CheckRegistry.php`, `src/Report.php` (`profileText()`), `tests/ProfileSharedTimeTest.php`
- Excluded context: `src/Checks/` (only read the check that the counts name), the formatters other than JSON
- Estimated context pack: approximately 12k tokens, UTF-8 bytes / 4 over the files named above (measured 2026-12-06)
- Estimated delivery budget: S, 1 loop cycle and 15k–25k total tokens
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [x] **Count the views.** In `SourceViews`, count the files read and the tokenizer passes (and the Blade, JS and taint views), and remember for each count the name of the check that asked first (`CheckRegistry` tells `SourceViews` the name of the running check).
  - Touchpoints: `src/SourceViews.php`, `src/SourceFiles.php` (the Facade), `src/CheckRegistry.php`, `src/Report.php`, `src/Formatters/JsonFormatter.php`.
  - Tests: two FileChecks that ask for the same view: the count is the file count, and the first check in the run gets the files.
- [x] **Print them.** `(file reads)` and `(tokenizer)` lines get the count (`N reads`, `N views`), and a `first asked by:` list of the top 3 checks with their file counts. JSON `shared_ms` stays; a new `shared_files` key holds the counts.
  - Ship-it-fully: `docs/taint-and-architecture.md` (the `--profile` part) and `CHANGELOG.md`.

## Acceptance

- `php bin/security-check <app folder> --offline --profile` prints the file count on the `(file reads)` and `(tokenizer)` lines and the top 3 checks that asked first.
- `vendor/bin/pest tests/ProfileSharedTimeTest.php` passes with the new tests.
- The scan time (median of 5 `duration_ms`) changes by at most +2%, and the sorted finding list of 3 apps does not change.
- The owner sees which check to make faster first.

## Tradeoffs & risks

- One more array write per view build: measure the time before and after.
- The name of the running check is state in `SourceViews`: reset it after each check, so a view built in `applies()` counts as `(file lists)`.

## How to work on this

Work on a branch from `dev`. Add the counts first, then the output. Measure with `php bin/security-check <app folder> --offline --json` (median of 5 `duration_ms`) before and after, and compare the sorted finding lists. Write and run tests only on the owner's request, or at the merge: `vendor/bin/pest tests/ProfileSharedTimeTest.php`.
