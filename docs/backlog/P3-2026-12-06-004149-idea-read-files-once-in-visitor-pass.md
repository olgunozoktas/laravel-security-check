# Idea: Read Each File Once: Move the Whole-App Sweeps of login-throttle and file-upload-config Into the Visitor Pass

Created: 2026-12-06 00:41:49
Priority: **P3** (a speed gain on large apps only; the findings do not change)
GitHub Issue: [#60](https://github.com/olgunozoktas/laravel-security-check/issues/60)
Tags: back-end, idea, performance
Group: Engine
Need: measured 2026-12-06 02:40 +0200 with `php bin/security-check <app> --offline --json --profile` (`shared_files.reads.count`, 3 runs each, the counts are the same in each run): on a Laravel app of 3,884 files (13.8 MB of PHP in `app/` and `resources/views/`), a scan makes 11,789 file reads; with `--except=login-throttle,file-upload-config` it makes 5,070 (−6,719 reads, −57%). `--profile` names `login-throttle` (3,378 reads) and `file-upload-config` (3,368 reads) as the two checks that ask first for the most reads. The ms of the reads were 453–1,536 ms in the 3 full runs: the machine had much swap in use, so the time is noise; the counts are the point.
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

The visitor pass of `CheckRegistry::run()` visits each file once for all `FileCheck`s, while its views are in memory. After that pass, two checks that are not `FileCheck`s read the whole app again in `run()`:

- `login-throttle` (`src/Checks/Code/LoginThrottle.php`) runs `grepPhp()` over every `.php` file in `app/` and `resources/views/`.
- `file-upload-config` (`src/Checks/Livewire/FileUploadConfig.php`) reads `phpText()` of every Livewire component to find `WithFileUploads`.

The view cache in `SourceViews::remember()` holds at most 16 MB, and it empties all its pools when it is full. On a large app, one sweep of the raw text and the derived views is more than 16 MB, so each of the two sweeps finds an empty cache and reads each file again from the disk. A larger cache or a least-recently-used cache does not help: a sweep that is larger than the cache gets no hits in either case. The fix is to let the two checks look at each file in the visitor pass, when the file is already in memory.

## Context and token budget

- Required context: `src/CheckRegistry.php`, `src/SourceViews.php`, `src/PostFileCheck.php`, `src/Checks/Code/LoginThrottle.php`, `src/Checks/Livewire/FileUploadConfig.php`, `src/Livewire/Components.php`, the existing tests of the two checks (`grep -rln "login-throttle\|file-upload-config" tests/`)
- Excluded context: the other checks in `src/Checks/` (they are already `FileCheck`s), the formatters
- Estimated context pack: approximately 9k tokens, UTF-8 bytes / 4 over the source files named above (27,145 bytes of the five main files, measured 2026-12-06) plus the two checks' tests
- Estimated delivery budget: S, 1 loop cycle and 20k–30k total tokens
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [ ] **Make `login-throttle` a `PostFileCheck`.** Its `files()` returns the `.php` files of `app/` and `resources/views/`; its `checkFile()` keeps each file that matches the `RateLimiter` pattern (and the login words); its `runGlobal()` reads the routes and gives the finding. The finding text, the severity and `appliesToDiff()` stay the same.
  - Touchpoints: `src/Checks/Code/LoginThrottle.php`.
  - Tests: the existing tests of `login-throttle` must pass unchanged; one test proves that the check reads no file in `runGlobal()` (`CheckRegistry::lastSharedCounts()` gives it no read on an app where the file checks read every file first).
- [ ] **Make `file-upload-config` a `PostFileCheck`.** Its `files()` returns the Livewire component files (`Components::files()`); its `checkFile()` keeps the files that use `WithFileUploads`; its `runGlobal()` reads the config and gives the finding.
  - Touchpoints: `src/Checks/Livewire/FileUploadConfig.php`, `src/Livewire/Components.php` (only to read).
  - Tests: as for `login-throttle`.
- [ ] **Measure.** Write the reads count and the median of 5 `duration_ms` before and after in the PR, for 3 apps.
  - Ship-it-fully: CHANGELOG `[Unreleased]` line; `docs/taint-and-architecture.md` (the `--profile` example) when its numbers change.

## Acceptance

- `vendor/bin/pest <the tests of the two checks>` passes with no change to their expectations.
- `php bin/security-check <the 3,884-file app> --offline --json --profile` gives `shared_files.reads.count` at most about 5,100 (it was 11,789), and `login-throttle` and `file-upload-config` are not in `shared_files.reads.first`.
- The sorted finding list of 3 apps is the same before and after.
- The owner sees a lower `(file reads)` count in `--profile` on a large app.

## Tradeoffs & risks

- A `PostFileCheck` keeps state between `checkFile()` and `runGlobal()`: reset it at the start of each run, so a second run (for example with `--diff`) gives no old hits.
- With `--cache`, a cache hit skips `checkFile()`: the kept hits of a cached file are lost. Check how the other `PostFileCheck`s (for example `SecretsInCode`) handle this before the change; if they do not, keep the hits in the cached result or keep the old `run()` path when the cache is on.
- `--diff` gives `files()` only the changed files: `login-throttle` must still see the whole app, as `appliesToDiff()` says now.

## How to work on this

Work on a branch from `dev`, after the owner's `go`. Read [`docs/backlog/P3-2026-12-06-004149-idea-read-files-once-in-visitor-pass.md`](P3-2026-12-06-004149-idea-read-files-once-in-visitor-pass.md) and the `PostFileCheck` contract first, then change `login-throttle`, then `file-upload-config`. Measure the reads with `php bin/security-check <app folder> --offline --json --profile` (`shared_files.reads`) and the time with the median of 5 `duration_ms`, before and after; compare the sorted finding lists. Write and run tests only on the owner's request, or at the merge: `vendor/bin/pest tests/<file>.php`, each file alone.
