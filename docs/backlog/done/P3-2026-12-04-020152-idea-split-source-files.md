# Idea: Split SourceFiles.php Into the File List and the Source Views

Created: 2026-12-04 02:01:52
Priority: **P3** (code size; no behaviour change)
GitHub Issue: [#27](https://github.com/olgunozoktas/laravel-security-check/issues/27)
Done: 2026-12-05 — built on branch `refactor/split-source-files` (PR to `dev`); ships in v0.4.2. `wc -l` gives `SourceFiles.php` 298, `SourceViews.php` 296, `SourceGrep.php` 110 lines. The sorted finding lists of 5 applications before and after are equal (123, 163, 228, 8 and 13 findings). A cold scan of a 3,097-file application: median of 3 runs 958 ms before, 947 ms after (-1.1%).
Tags: back-end, idea, go
Approved: 2026-12-05 (the owner's go)
Group: Engine
Need: measured 2026-12-04 02:00: `wc -l src/SourceFiles.php` gives 597 lines, over the 400-line code-file signal; it holds the file list (`list`, `listAll`, `--diff` filter), the cached views (`phpText`, `phpLines`, `phpTaint`, `bladeText`, `jsText`) and the grep helpers.
Size: M
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

`src/SourceFiles.php` has three jobs: it lists the files of a scan (with the `--diff` filter and the large-file
limit), it caches the views of one file (raw, comment-stripped, string-stripped, Blade, JS, taint map), and it greps
files. Each check reaches it as `$context->files`. A split keeps that one entry, so no check changes.

## Context and token budget

- Required context: `src/SourceFiles.php`, `src/Context.php`, `tests/EnginePerformanceTest.php`.
- Excluded context: the checks (they only call `$context->files`).
- Estimated context pack: approximately 9k tokens (estimated, the 3 files).
- Estimated delivery budget: M.

## Items

- [x] **Move the cached views** to `src/SourceViews.php`, and the grep helpers to `src/SourceGrep.php`;
  `SourceFiles` keeps its public methods and delegates (Facade), so no check changes.
- [x] **Keep the one-pass tokenizer cache** (`scanPhp`) in one place.
- [x] **Prove the same findings:** scan 5 applications before and after; the sorted finding lists must be equal.

## Acceptance

- `wc -l src/SourceFiles.php` gives fewer than 400 lines.
- `vendor/bin/pest tests/EnginePerformanceTest.php` passes, and the scan time of a 3,000-file application stays within 5%.
- What the owner sees: nothing changes in the output.

## Tradeoffs & risks

- One more call per view lookup: measure the cold scan time before and after.

## How to work on this

1. Time a cold scan of one large application (median of 3 runs).
2. Move the code, run `vendor/bin/pest tests/EnginePerformanceTest.php`, and compare the 5 finding lists.
3. Time the scan again and write both numbers in the PR.
