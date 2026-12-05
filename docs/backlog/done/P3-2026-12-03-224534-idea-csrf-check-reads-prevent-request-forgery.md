# Idea: csrf-exceptions Also Reads preventRequestForgery(except:)

Created: 2026-12-03 22:45:34
Priority: **P3** (a missed finding; no false finding)
GitHub Issue: [#20](https://github.com/olgunozoktas/laravel-security-check/issues/20)
Done: 2026-12-05 — built with tests on branch `feat/csrf-prevent-request-forgery` (PR to `dev`); ships in v0.4.2
Tags: back-end, security, idea, go
Approved: 2026-12-05 (the owner's go)
Group: Code checks
Need: measured 2026-12-03 on v0.1.1: `grep -c preventRequestForgery src/Checks/Code/CsrfExceptions.php` gives 0. In Laravel 13.45, `validateCsrfTokens(array $except)` only calls `preventRequestForgery($except)` (`Illuminate\Foundation\Configuration\Middleware`), so an application that writes the new name gets 0 findings for each URI that it excludes.
Size: S
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

The check `csrf-exceptions` (`src/Checks/Code/CsrfExceptions.php`) reads `bootstrap/app.php` and
`app/Http/Middleware/VerifyCsrfToken.php`. Its pattern matches only `validateCsrfTokens(except: [...])` and
`$except = [...]`. Laravel 13 names the same call `preventRequestForgery(except: [...])`; `validateCsrfTokens()` is
now an alias of it. So this code in a Laravel application gives no finding:

```php
->withMiddleware(function (Middleware $middleware) {
    $middleware->preventRequestForgery(except: ['logout', '/logout']);
})
```

Expected: 2 findings (low), one for each URI, as `validateCsrfTokens(except: ['logout', '/logout'])` gives.
Got: 0 findings. A form that another site can post (here a sign-out) stays unreported.

## Context and token budget

- Required context: `src/Checks/Code/CsrfExceptions.php`, `src/SecurityStandards.php` (the `csrf-exceptions` example),
  `tests/CodeChecksTest.php` (the csrf-exceptions test near line 54).
- Excluded context: the other checks.
- Estimated context pack: approximately 3k tokens (estimated, the 3 files).
- Estimated delivery budget: S.

## Items

- [x] **Widen the pattern** in `src/Checks/Code/CsrfExceptions.php` to `(?:validateCsrfTokens|preventRequestForgery)\s*\(\s*except\s*:\s*`.
- [x] **Read a positional list too:** `preventRequestForgery(['logout'])` (the first parameter is `$except`).
- [x] **Add test cases:** the named and the positional form of both method names give one finding for each URI;
  `preventRequestForgery(originOnly: true)` with no list gives none.
- [x] **Name both calls** in `src/SecurityStandards.php` (the `bad` and `good` examples) and in the README's check list.

## Acceptance

- `vendor/bin/pest tests/CodeChecksTest.php --filter 'CSRF exceptions'` passes, with the new cases above.
- A fixture `bootstrap/app.php` with `$middleware->preventRequestForgery(except: ['logout', '/logout']);` gives 2 low
  findings from `php artisan security:check --only=code`.
- What the owner sees: `security:check` reports a CSRF exclusion in a Laravel 13 application.

## Tradeoffs & risks

- A wider pattern can also match a comment that shows the call; the check already reads `phpText()`, so test that a
  commented-out call gives no finding.

## How to work on this

1. Change the pattern and the standards example.
2. Add the test cases (a change to this package gets its tests), and run `vendor/bin/pest tests/CodeChecksTest.php --filter 'CSRF exceptions'`.
3. Put the old pattern back in memory or in a copy, and see the new cases fail.
4. Add a change note and a CHANGELOG line; tag a patch version after the merge.
