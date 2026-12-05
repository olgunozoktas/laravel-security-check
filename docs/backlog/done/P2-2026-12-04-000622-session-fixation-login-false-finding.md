# Stop Reporting Auth::login() and Auth::attempt() as Session Fixation

Created: 2026-12-04 00:06:22
Priority: **P2** (a false Medium finding on safe code in most applications; not P1, because the finding is noise, not a missed risk)
GitHub Issue: [#33](https://github.com/olgunozoktas/laravel-security-check/issues/33)
Done: 2026-12-05 — fixed with tests on branch `fix/five-false-findings` (PR to `dev`); ships in v0.4.2
Tags: back-end, security, go
Approved: 2026-12-05 (the owner's go)
Group: Code checks
Need: measured 2026-12-03 23:19 UTC: a full `security:check` scan of one Laravel 13 application reported 1 `session-fixation` finding on a controller that calls `Auth::login($user)`; read by hand, it is false. Source fact: `Illuminate\Auth\SessionGuard::login()` calls `updateSession()`, which calls `$this->session->regenerate(true)` (laravel/framework v12.71.0, `src/Illuminate/Auth/SessionGuard.php`, `updateSession()`). `attempt()` and `loginUsingId()` call `login()`. Measured again 2026-12-04 00:18 UTC with v0.4.1 in a second Laravel application: 1 Medium finding of the same shape, false.
Size: S
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

The check `session-fixation` (`src/Checks/Code/SessionFixation.php`) has two halves:

1. **The login half** reports `Auth::login()`, `Auth::loginUsingId()` and `Auth::attempt()` (also through
   `Auth::guard(...)` and `auth()`) when the same file has no `session()->regenerate()`. `runGlobal()` reports a form
   request (`app/Http/Requests/`) that logs the user in when no code that type-hints it regenerates the session.
2. **The logout half** reports `Auth::logout()` when the file has no `session()->invalidate()`.

The login half is wrong for the session guard, which is Laravel's default: `SessionGuard::login()` already
regenerates the session ID and deletes the old session (`regenerate(true)`), so a planted session ID is not valid
after login. A token guard (Sanctum tokens, Passport) has no session to fix. So the finding "an attacker who planted a
session ID before login can hijack the authenticated session" is false on Laravel 12 and 13, which are the versions
that this package supports (`composer.json`: `laravel/framework ^12.0|^13.0`).

The logout half is correct: `SessionGuard::logout()` clears the user and cycles the remember token, but it does not
invalidate the session data or the CSRF token.

Laravel's documentation still shows `$request->session()->regenerate()` after `Auth::attempt()`. That call is
defense in depth, not a fix for a hole. The package can keep it as a `--strict` hint.

## Context and token budget

- Required context: `src/Checks/Code/SessionFixation.php`, the session-fixation tests in `tests/CodeChecksTest.php`
  (the test "reports session fixation on manual Auth::login/logout without regenerate/invalidate") and in
  `tests/CheckAccuracyTest.php` (the form request cases), the `session-fixation` entry in `src/SecurityStandards.php`,
  `src/Context.php` (the `strict` flag).
- Excluded context: every other check, the formatters and the engine; read `vendor/laravel/framework/src/Illuminate/Auth/SessionGuard.php` only for `login()`, `updateSession()` and `logout()`.
- Estimated context pack: approximately 12k tokens (estimated: UTF-8 bytes / 4 over the check, the two test files'
  relevant parts and the standards entry; 6,516 bytes for the check measured 2026-12-04).
- Estimated delivery budget: S, 1 loop cycle and 15k–30k total tokens.
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [x] **Change the login half in `src/Checks/Code/SessionFixation.php::checkFile()`:** report `login`, `loginUsingId`
  and `attempt` with no `regenerate()` only when `$context->strict` is true, at `Severity::Low`. Change the message to
  "Laravel's session guard regenerates the session at login; an explicit session()->regenerate() is defense in depth
  for a custom stateful guard." Keep the logout half as it is (Medium, default mode).
- [x] **Change `runGlobal()` in the same way:** a form request that logs the user in gives a finding only in `--strict`
  mode, at `Severity::Low`, with the same message.
- [x] **Update the class docblock and the `session-fixation` entry in `src/SecurityStandards.php`:** the `bad` example
  is `Auth::logout(); return redirect('/');`, the `good` example is
  `Auth::logout(); $request->session()->invalidate(); $request->session()->regenerateToken();`.
- [x] **Update the README row of `session-fixation`** and add a CHANGELOG line under `[Unreleased]` → `Fixed`:
  "session-fixation: Auth::login(), Auth::attempt() and Auth::loginUsingId() no longer give a Medium finding (the
  session guard regenerates the session); they give a Low hint in --strict mode."
- [x] **Change the tests:** in `tests/CodeChecksTest.php`, the bad case `Auth::login($user); Auth::logout();` gives
  only `['medium']` (the logout) in default mode, and `['low', 'medium']` in strict mode. In
  `tests/CheckAccuracyTest.php`, the form request cases give no finding in default mode and one Low finding in strict
  mode. Add a case: `Auth::guard('web')->attempt($credentials)` with no regenerate gives no finding in default mode.

## Acceptance

- `vendor/bin/pest tests/CodeChecksTest.php --filter="session fixation"` passes.
- `vendor/bin/pest tests/CheckAccuracyTest.php --filter="form request"` passes (narrow the filter to the session-fixation cases if the name differs).
- `php artisan security:check --only=session-fixation` on a Laravel application whose login controller calls
  `Auth::login($user)` with no `regenerate()` prints no finding; with `--strict` it prints one Low finding.
- What the owner sees: a scan no longer reports a Medium "session fixation" on a normal login controller.

## Tradeoffs & risks

- A custom guard that implements `StatefulGuard` and does not regenerate the session loses its default finding. It
  keeps the `--strict` hint. Such guards are rare; the check cannot tell which guard class `Auth::guard('name')`
  resolves to without reading `config/auth.php`. Out of scope: reading `config/auth.php` to report custom guards in
  default mode (a possible later item).
- Applications that ignored this finding in a baseline get a stale baseline entry; `security:check` already reports
  the stale count.

## How to work on this

1. Read the files named under "Required context" and `SessionGuard::login()` / `updateSession()` in vendor.
2. Change the check, the standards entry, the README row and the CHANGELOG, as the Items say.
3. Change the tests (a change to this package gets its tests), then run
   `vendor/bin/pest tests/CodeChecksTest.php --filter="session fixation"` and the narrow
   `tests/CheckAccuracyTest.php` filter.
4. Break the fix in a proof copy (put the default-mode login finding back) and see a test fail.
5. Open the PR to `dev` for [`docs/backlog/P2-2026-12-04-000622-session-fixation-login-false-finding.md`](P2-2026-12-04-000622-session-fixation-login-false-finding.md).
