# Read Route Closures in sensitive-endpoint-throttle

Created: 2026-12-04 00:18:47
Priority: **P2** (a false Medium finding on safe routes; not P1, because the finding is noise, not a missed risk)
GitHub Issue: [#37](https://github.com/olgunozoktas/laravel-security-check/issues/37)
Done: 2026-12-05 — fixed with tests on branch `fix/five-false-findings` (PR to `dev`); ships in v0.4.2
Tags: back-end, security, go
Approved: 2026-12-05 (the owner's go)
Group: Code checks
Need: measured 2026-12-04 00:18 UTC: a full `security:check` scan of one Laravel application with v0.4.1 reported Medium `sensitive-endpoint-throttle` findings on `POST forgot-password` and `POST reset-password` routes whose closures only call `abort(404)` (the feature is off); read by hand, they are false. Source: `SensitiveEndpointThrottle::controllerUsesRateLimiter()` returns `false` at once when the route action is `Closure`.
Size: S
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

`sensitive-endpoint-throttle` (`src/Checks/Code/SensitiveEndpointThrottle.php`) walks the router's `POST` routes
whose URI is a password-reset, OTP or magic-link path (`SENSITIVE_URI`). It passes a route with `throttle`
middleware, or a route whose controller file calls `RateLimiter::tooManyAttempts()`, `RateLimiter::attempt()`,
`RateLimiter::hit()` or `ensureIsNotRateLimited`.

A route with a closure action never passes the second test: `controllerUsesRateLimiter()` returns `false` for
`Closure`. So the check reports two safe shapes:

```php
// The feature is off: nothing to brute-force, no email is sent.
Route::post('forgot-password', fn () => abort(404));

// The closure has its own rate limit.
Route::post('send-otp', function (Request $request) {
    if (RateLimiter::tooManyAttempts('otp:'.$request->ip(), 5)) { abort(429); }
    // ...
});
```

## Context and token budget

- Required context: `src/Checks/Code/SensitiveEndpointThrottle.php`, the test "reports password-reset and OTP POST
  endpoints missing throttle middleware" in `tests/CodeChecksTest.php`.
- Excluded context: the other route checks; read `src/Checks/Code/LoginThrottle.php` only if it already reads closure
  bodies (reuse its helper then).
- Estimated context pack: approximately 3k tokens (estimated: UTF-8 bytes / 4 over the check, 3,036 bytes measured
  2026-12-04, and one test).
- Estimated delivery budget: S, 1 loop cycle and 15k–30k total tokens.
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [x] **Read the closure body:** when `$route->getAction('uses')` is a `Closure`, get its file and lines with
  `ReflectionFunction` (`getFileName()`, `getStartLine()`, `getEndLine()`), and read the body from the masked PHP text
  of that file (`$context->files->phpLines()`), only when the file is under the application base.
- [x] **Pass a closure that only refuses:** a body whose only statement is `abort(404)`, `abort(403)`, `abort(405)`,
  `abort(410)` or the same through `abort_if(true, …)` / `abort_unless(false, …)` gives no finding.
- [x] **Pass a closure with its own rate limit:** use the same `RateLimiter` pattern as `controllerUsesRateLimiter()`
  on the closure body.
- [x] **Add a CHANGELOG line** under `[Unreleased]` → `Fixed`: "sensitive-endpoint-throttle: reads route closures; a
  closure that only aborts, or that calls RateLimiter, is no longer reported."
- [x] **Add tests in `tests/CodeChecksTest.php`:** `Route::post('forgot-password', fn () => abort(404))` gives no
  finding; a closure with `RateLimiter::tooManyAttempts(` gives no finding; `Route::post('reset-password', fn () => 1)`
  still gives one Medium finding. The closures must be in a file under the test app's base path (write a routes file
  and require it), because the check reads the body from the file.

## Acceptance

- `vendor/bin/pest tests/CodeChecksTest.php --filter="POST endpoints missing throttle"` passes, plus each new test by its name.
- `php artisan security:check --only=sensitive-endpoint-throttle` on a Laravel application with
  `Route::post('forgot-password', fn () => abort(404))` prints no finding.
- What the owner sees: the scan stops reporting switched-off reset routes.

## Tradeoffs & risks

- A closure defined in a vendor file or in `eval()` code has no readable body: the check keeps reporting it (the safe
  side).
- A closure that aborts only on a condition (`abort_unless(config('features.reset'), 404)`) is still reported: the
  feature can be on.

## How to work on this

1. Read the check and the test named under "Required context".
2. Add the closure reading and the CHANGELOG line, as the Items say.
3. Add the tests (a change to this package gets its tests), then run each new test by its name with
   `vendor/bin/pest tests/CodeChecksTest.php --filter="<test name>"`.
4. Break the fix in a proof copy (return `false` for a closure again) and see the new tests fail.
5. Open the PR to `dev` for [`docs/backlog/P2-2026-12-04-001847-throttle-check-reads-route-closures.md`](P2-2026-12-04-001847-throttle-check-reads-route-closures.md).
