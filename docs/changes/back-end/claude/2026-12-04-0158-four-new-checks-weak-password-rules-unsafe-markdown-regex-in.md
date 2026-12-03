# Four new checks (weak-password-rules, unsafe-markdown, regex-injection, trusted-hosts) and public/hot in public-files

Date: 2026-12-04 01:58 +0300. Agent: claude.

- **What changed:** four new checks (100 -> 104): `weak-password-rules` (`src/Checks/Code/WeakPasswordRules.php`,
  CWE-521), `unsafe-markdown` (`src/Checks/Code/UnsafeMarkdown.php`, CWE-79), `regex-injection`
  (`src/Checks/Code/RegexInjection.php`, CWE-1333) and `trusted-hosts` (`src/Checks/Config/TrustedHosts.php`,
  CWE-640, Low; Medium in `--strict`). `public-files` also reports `public/hot` in production. Each new check has a
  `SecurityStandards` entry, so `--explain=<check>` works. The `app-key` explain text now names the cipher rule.
- **The command:** `php artisan security:check` (or `bin/security-check <folder>`); one check alone:
  `php artisan security:check --only=unsafe-markdown`; the tests: `vendor/bin/pest tests/NewChecksTest.php`.
- **When to run it:** before each merge of an application, as before. Run the test file after a change to one of
  the four checks, `public-files` or the strict list in `src/Runner.php`.
- **What it must never do:** `unsafe-markdown` must not report a mail `->markdown('view')` call, a Filament column
  `->markdown()`, or `{{ }}` output (Blade escapes it). `regex-injection` must report only request or tainted data in
  the pattern (the first argument), never in the subject. `weak-password-rules` must not report a login form or
  `current_password`. `trusted-hosts` must read commented-out code as absent.
