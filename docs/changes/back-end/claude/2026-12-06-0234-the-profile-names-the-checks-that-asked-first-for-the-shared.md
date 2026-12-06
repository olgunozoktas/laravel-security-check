# The profile names the checks that asked first for the shared file reads and views

Date: 2026-12-06 02:34 +0200. Agent: claude.

- **What changed:** `--profile` adds to the `(file reads)` and `(tokenizer)` lines the count of reads and views of the run, and the 3 checks that asked first for the most of them (`N reads; first asked by: a n, b n, c n`). `src/SharedWork.php` holds the shared time and counts; `SourceViews` reports each read and view to it; `CheckRegistry` names the running check (`(file lists)` before the checks, `(no check)` after them) and takes the check names once per run. `--format=json` gets the counts in `shared_files` (`reads` and `tokenizer`, each `{count, first}`).
- **The command:** `php bin/security-check <app folder> --offline --profile`, or `php artisan security:check --profile`. Tests: `vendor/bin/pest tests/ProfileSharedCountsTest.php`.
- **When to run it:** before speed work on the checks: a check that asks first for many views is the one to give a cheaper gate.
- **What it must never do:** change a finding, the scan time or the `--cache` key (the check names of a file in run order); give a read after the run to the last check.
