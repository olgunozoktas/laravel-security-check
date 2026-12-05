# Skip the bcrypt Rounds Rule of auth-config in the Testing Environment

Created: 2026-12-04 00:18:47
Priority: **P2** (a false Medium finding whenever the scan runs with APP_ENV=testing; not P1, because the finding is noise, not a missed risk)
GitHub Issue: [#36](https://github.com/olgunozoktas/laravel-security-check/issues/36)
Done: 2026-12-05 — fixed with tests on branch `fix/five-false-findings` (PR to `dev`); ships in v0.4.2
Tags: back-end, security, go
Approved: 2026-12-05 (the owner's go)
Group: Code checks
Need: measured 2026-12-04 00:18 UTC: a `security:check` scan of one Laravel application, run in the `testing` environment, reported the Medium `auth-config` finding "hashing.bcrypt.rounds is 4"; the value 4 comes from `<env name="BCRYPT_ROUNDS" value="4"/>` in `phpunit.xml`, which the Laravel application skeleton ships; read by hand, it is false for the live environment. Source: `AuthConfig::run()` reads `$context->config('hashing.bcrypt.rounds')` with no environment test.
Size: S
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

`auth-config` (`src/Checks/Config/AuthConfig.php`) reports `hashing.bcrypt.rounds` below 10. It reads the config of
the environment that runs the scan. The Laravel skeleton's `phpunit.xml` sets `BCRYPT_ROUNDS=4` to make tests fast.
So a scan that runs with `APP_ENV=testing` (inside a test, in CI with the test environment, or with
`--env=testing`) reports the test value, which no live server uses.

`Context::environment()` (`src/Context.php`) returns the current environment name. Other config checks already test
`$context->production()`; none test for `testing`.

## Context and token budget

- Required context: `src/Checks/Config/AuthConfig.php`, `src/Context.php` (`environment()`, `production()`), the test
  "reports weak auth, cipher, bcrypt, Sanctum expiration and public local disk root" in `tests/ConfigChecksTest.php`.
- Excluded context: the other config checks and the code checks.
- Estimated context pack: approximately 3k tokens (estimated: UTF-8 bytes / 4 over the check, 3,482 bytes measured
  2026-12-04, the two Context methods and one test).
- Estimated delivery budget: S, 1 loop cycle and 15k–30k total tokens.
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [x] **Skip the rounds rule when `$context->environment() === 'testing'`** in `AuthConfig::run()`. Keep it in every
  other environment, also `local`.
- [x] **Keep the existing test true:** the package's Testbench app runs as `testing`, so the test that expects the
  rounds finding must set another environment first (`app()['env'] = 'local'`, and back after), or the test must
  build the Context with a fake environment if the Context supports one.
- [x] **Add a CHANGELOG line** under `[Unreleased]` → `Fixed`: "auth-config: the bcrypt rounds rule no longer reports
  the testing environment's value (Laravel's phpunit.xml sets BCRYPT_ROUNDS=4)."
- [x] **Add a test in `tests/ConfigChecksTest.php`:** with the environment `testing` and `hashing.bcrypt.rounds = 4`,
  `AuthConfig` gives no rounds finding; with `local` and 4, it gives one Medium finding.

## Acceptance

- `vendor/bin/pest tests/ConfigChecksTest.php --filter="bcrypt"` passes (the changed test and the new one).
- `APP_ENV=testing BCRYPT_ROUNDS=4 php artisan security:check --only=auth-config` on a Laravel application prints no
  rounds finding; `APP_ENV=local BCRYPT_ROUNDS=4` prints one Medium finding.
- What the owner sees: a scan in CI's test environment stops reporting the test-only bcrypt cost.

## Tradeoffs & risks

- A server that runs in production with `APP_ENV=testing` loses the finding. That is a wrong setup on its own, and
  other checks (debug mode, environment) cover it.
- Out of scope: a note in the command output that the scan reads the testing config. Other checks may show the same
  effect; a later item can measure them first.

## How to work on this

1. Read the files named under "Required context".
2. Add the environment test and the CHANGELOG line, as the Items say.
3. Change and add the tests (a change to this package gets its tests), then run
   `vendor/bin/pest tests/ConfigChecksTest.php --filter="bcrypt"`.
4. Break the fix in a proof copy (remove the environment test) and see the new test fail.
5. Open the PR to `dev` for [`docs/backlog/P2-2026-12-04-001847-bcrypt-rounds-in-testing-env.md`](P2-2026-12-04-001847-bcrypt-rounds-in-testing-env.md).
