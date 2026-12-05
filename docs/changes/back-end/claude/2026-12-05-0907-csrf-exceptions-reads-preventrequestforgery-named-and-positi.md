# csrf-exceptions reads preventRequestForgery() named and positional lists

Date: 2026-12-05 09:07 +0200. Agent: claude.

- **What changed:** `csrf-exceptions` (issue #20) reads `preventRequestForgery()`, the Laravel 13 name of `validateCsrfTokens()`. It reads the URI list named (`except: [...]`, also after `originOnly:` or `allowSameSite:`) or as the first positional argument, for both names. The pattern is the constant `CsrfExceptions::EXCEPT_LIST`.
- **The command:** `php artisan security:check --only=code`.
- **When to run it:** after an update to v0.4.2; a Laravel 13 application that excludes URIs with `preventRequestForgery()` now gets one finding for each URI.
- **What it must never do:** never report `preventRequestForgery(originOnly: true)` with no list, and never report a call in a comment.
