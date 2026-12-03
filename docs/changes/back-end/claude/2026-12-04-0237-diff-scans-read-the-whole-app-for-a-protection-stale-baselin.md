# Diff scans read the whole app for a protection; stale baseline counts only scanned files; a 0-file diff says nothing was scanned

Date: 2026-12-04 02:37 +0300. Agent: claude.

- **What changed:** under `--diff` / `--staged`, seven checks look for their protection in the whole app
  (`SourceFiles::listAll()`), not only in the changed files: `login-throttle`, `security-headers` (its CSP findings
  stay on the changed files), `eloquent-strict-mode`, `livewire-update-throttle`, the static persistent middleware
  list of `middleware-not-repeated`, and the tenancy and Filament detection of `multi-tenancy-bypass` and
  `filament-admin-access`. `Baseline::filter()` takes the scanned file set and counts a stale entry only in a scanned
  file. A diff with 0 changed files writes "0 files changed, so nothing was scanned" on stderr (command and
  `bin/security-check`); the exit code stays 0.
- **The command:** `php artisan security:check --diff=origin/dev` (or `bin/security-check <folder> --diff=<ref>`);
  the tests: `vendor/bin/pest tests/DiffModeEvidenceTest.php`.
- **When to run it:** before each merge of an application, as before. Run the test file after a change to one of
  these checks, `Baseline`, `SourceFiles::list()` / `listAll()` or the diff branch of the command.
- **What it must never do:** a check that reports the ABSENCE of a protection must never read its evidence with
  `list()`: under `--diff` that list holds only the changed files. A finding about a file (a CSP line) must stay on
  `list()`, so that a diff scan reports only the changed files. The 0-file note must stay on stderr, so that JSON and
  SARIF output stay valid.
