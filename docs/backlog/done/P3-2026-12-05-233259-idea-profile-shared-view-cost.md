# Idea: Show the Shared File and Tokenizer Time as Its Own Line in --profile

Created: 2026-12-05 23:32:59
Priority: **P3** (a measurement tool; it points speed work at the right place)
GitHub Issue: [#51](https://github.com/olgunozoktas/laravel-security-check/issues/51)
Done: 2026-12-06 — `--profile` prints `(file lists)`, `(file reads)` and `(tokenizer)` lines, and JSON gets `shared_ms`; the top check of a 3,880-file app went from 228–275 ms to 28 ms, the sum of the lines is 96% of the total, and the findings of 3 apps did not change. A third line `(file lists)` was added: without it the sum was 86–92% of the total.
Tags: back-end, idea, go
Approved: 2026-12-06 (the owner's go)
Group: Engine
Need: measured 2026-12-06 01:30 +0200 with `php bin/security-check <app> --offline --profile`, and the median of 5 runs of `--json` with and without `--except=<check>`: `--profile` gives `command-injection` 178 ms (app A, 3,100 files) and 228 ms (app B, 3,880 files), but the scan of app B without it takes 1,421 ms against 1,410 ms with it: its true cost is -11 ms (0%). The time is the shared one-pass tokenizer, which `phpBacktickLines()` starts for each PHP file. In app C (2,551 files) `secrets-in-code` gets 271 ms and costs 236 ms (20%); reading the 2,548 files that it lists (14.8 MB) takes 304 ms, and its `SECRET` regex 29 ms.
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

`--profile` adds the time of each check, from `CheckRegistry::run()`. The first check that asks `SourceFiles` for a view of a file (its text, its PHP lines, its taint view) pays to read and tokenize the file. Later checks get the cached view at no cost. So the profile puts the shared cost on one check, and a person who wants a faster scan works on the wrong check. Measured on 2026-12-06: the top check of the profile of two apps costs nothing.

The profile must show the shared work apart: the time to read files, and the time of the tokenizer pass, each as its own line. Then each check line is its own work.

## Context and token budget

- Required context: `src/CheckRegistry.php`, `src/SourceViews.php`, `src/SourceFiles.php`, `src/Report.php` (`profileText()`), `tests/StrictAndEngineTest.php` (the `--profile` test)
- Excluded context: `src/Checks/` (the checks do not change), the formatters
- Estimated context pack: approximately 14k tokens, UTF-8 bytes / 4 over the files named above (measured 2026-12-06)
- Estimated delivery budget: S, 1–2 loop cycles and 20k–30k total tokens
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [x] **Time the shared views.** In `SourceViews`, add the time of each file read and each tokenizer pass to two counters (`hrtime(true)`), and give them to `CheckRegistry`.
  - Touchpoints: `src/SourceViews.php`, `src/CheckRegistry.php` (subtract the shared time from the check that was running), `src/Report.php`.
- [x] **Print them in `--profile`.** `profileText()` prints `  (file reads)` and `  (tokenizer)` lines before the check lines; `--format=json` gets `"shared_ms": {"reads": …, "tokenizer": …}`.
  - Tests: a test that runs two checks which read the same files, and asserts that the check lines do not hold the read time (the order of the checks does not change the check lines by more than a small margin).
  - Ship-it-fully: `README.md` (the `--profile` lines) and `CHANGELOG.md`.

## Acceptance

- `php bin/security-check <app> --offline --profile` prints a `(file reads)` and a `(tokenizer)` line.
- On app B (3,880 files), the `command-injection` line is less than 20 ms (it was 228 ms).
- The sum of the shared lines and the check lines is within 5% of the total `duration_ms`.
- The findings of a scan do not change (same sorted finding list on 3 apps before and after).

## Tradeoffs & risks

- `hrtime()` calls in the hot file loop cost time: measure the total scan time before and after (median of 5); accept at most +2%.
- The JSON output gets a new key; old keys do not change.

## How to work on this

Work on a branch from `dev`. Read [`docs/backlog/done/P3-2026-12-05-233259-idea-profile-shared-view-cost.md`](P3-2026-12-05-233259-idea-profile-shared-view-cost.md). Add the counters first, then the output. Measure with `php bin/security-check <app folder> --offline --json` (median of 5 `duration_ms`) before and after, and compare the sorted finding lists. Write and run tests only on the owner's request, or at the merge: `vendor/bin/pest tests/<NewTest>.php`.
