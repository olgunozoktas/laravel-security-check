# Five checks report fewer false findings: session-fixation, dynamic-sql-identifiers, weak-cryptography, sensitive-endpoint-throttle, auth-config

Date: 2026-12-05 09:02 +0200. Agent: claude.

- **What changed:** five checks stop reporting safe code (issues #33, #34, #36, #37, #38):
  - `session-fixation`: the login half (`Auth::login()`, `attempt()`, `loginUsingId()` and a form request that logs in) runs only with `--strict`, at Low. Laravel's session guard regenerates the session at login. The logout half stays Medium.
  - `dynamic-sql-identifiers`: the Livewire sort rule needs a Livewire component, a trait or a `*Component` subclass, and a public property that is not `readonly` or `#[Locked]` (`browserWritable()`).
  - `weak-cryptography`: `NOT_SECRET` word pairs; `version` + `nonce` is not a secret.
  - `sensitive-endpoint-throttle`: `closureIsSafe()` reads a route closure in an app file: only an abort (403, 404, 405, 410), or a `RateLimiter` call, passes.
  - `auth-config`: the bcrypt rounds rule skips `APP_ENV=testing`.
- **The command:** `php artisan security:check` (default mode) and `php artisan security:check --strict` (also the session-fixation login hint).
- **When to run it:** after an update to v0.4.2; a baseline entry for one of these findings becomes stale, and the scan reports the stale count.
- **What it must never do:** never drop the logout half of `session-fixation`; never pass a closure that aborts only on a condition; never skip the bcrypt rule in `production` or `local`.
