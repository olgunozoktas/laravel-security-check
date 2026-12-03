# Sixteen checks and the taint tracker report fewer false findings and catch missed cases

Date: 2026-12-04 01:42 +0300. Agent: claude.

- **What changed:** 16 existing checks and `TaintTracker` were corrected: false findings removed (plain-text mail
  views, an upload's temporary path, router-built URLs, chat-message `role` columns, substring secret names such as
  `$shipping`) and missed cases added (`{{ $user->name }}` in `x-data`, multi-line `<form>` tags, arrow functions
  with a return type, `Cache::flexible()`, a login form request whose controller does not regenerate the session,
  an `APP_KEY` of the wrong length for its cipher). New helper: `src/SecretName.php` (secret names by whole word
  parts). `SourceFiles::listAll()` lists files without the `--diff` filter, for a check that reads unchanged files.
  The full list is in `CHANGELOG.md` (Unreleased, Fixed).
- **The command:** `php artisan security:check` (or `bin/security-check <folder>`); the tests:
  `vendor/bin/pest tests/CheckAccuracyTest.php`.
- **When to run it:** before each merge of an application, as before. Run the test file after a change to one of
  the 16 checks, `TaintTracker` or `SecretName`.
- **What it must never do:** a check must not silence a finding by a file name alone (a mail view needs a mail
  folder), and a router call clears taint only when it is the whole value. `session-fixation` must not read other
  files in `checkFile()` (the per-file cache would go stale): its cross-file pass is `runGlobal()`.
