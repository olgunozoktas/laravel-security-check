# Idea: Report Update and Destroy Actions With No Authorization

Created: 2026-12-04 02:01:52
Priority: **P3** (a new heuristic check; it needs care to keep false findings low)
GitHub Issue: [#25](https://github.com/olgunozoktas/laravel-security-check/issues/25)
Done: 2026-12-05 — built with tests on branch `feat/missing-authorization` (PR to `dev`); ships in v0.4.2. On 5 Laravel applications the check read 26 update or destroy actions behind `auth` with a bound model (each other route had a guard middleware or no `auth`): 24 have an authorization shape, 2 give a finding. Both are read by hand: true (no check), in an application with no `register` route, so they are Low. A first run gave 4 false findings (an owner check in a `$this->` helper); the check now reads helpers two levels deep. False findings: 0 of 2.
Tags: back-end, security, idea, go
Approved: 2026-12-05 (the owner's go)
Group: Code checks
Need: measured 2026-12-04 02:00 on 5 Laravel applications with a regex scan of `app/Http/Controllers` (a `function (update|destroy)(` body without `authorize`, `Gate::`, `->can(`, `abort_if`/`abort_unless`, `policy`, an owner id compare or a typed request): 156 update/destroy actions, 18 with none of these. No existing check reads controller bodies for authorization: `unprotected-routes` only reads route middleware (`auth`, `can`, `signed`).
Size: M
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

An insecure direct object reference (IDOR, CWE-639 / CWE-862) is the most common access bug in Laravel applications:
`PUT /posts/{post}` is behind `auth`, but the action never checks that the signed-in user owns `$post`. The
check `unprotected-routes` (`src/Checks/Code/UnprotectedRoutes.php`) passes such a route, because `auth` is
present. A new check `missing-authorization` can read each `PUT`, `PATCH` and `DELETE` route of the router, find
its controller method, and report the method when neither the route nor the method nor its form request authorizes.

## Context and token budget

- Required context: `src/Checks/Code/UnprotectedRoutes.php` (router walk), `src/Checks/Code/SensitiveEndpointThrottle.php`
  (controller file by reflection), `src/SecurityStandards.php`, `tests/Pest.php`.
- Excluded context: the frontend, Livewire and dependency checks.
- Estimated context pack: approximately 8k tokens (estimated, the 4 files).
- Estimated delivery budget: M.

## Items

- [x] **Write `src/Checks/Code/MissingAuthorization.php`:** walk the router's `PUT`/`PATCH`/`DELETE` routes with a model
  parameter (`{post}`); skip a route with `can:`, `signed` or a role/permission middleware.
- [x] **Read the controller method body** (reflection, then the file): accept `$this->authorize(`, `Gate::`,
  `->can(`/`->cannot(`, `abort_if`/`abort_unless`, `->authorizeResource(` in the constructor, `#[Can]`/`#[Authorize]`
  attributes, a compare with the user's id, or a scoped query (`$request->user()->posts()->findOrFail(`).
- [x] **Read a type-hinted form request:** accept its `authorize()` when it returns something other than `true`.
- [x] **Report Medium** with the route URI and the method; add the `SecurityStandards` entry (CWE-639), the README
  row and count, and the CHANGELOG line.
- [x] **Add tests** in a new `tests/MissingAuthorizationTest.php`: each accepted shape gives no finding; a bare
  `$post->update($request->validated())` gives one.

## Acceptance

- `vendor/bin/pest tests/MissingAuthorizationTest.php` passes.
- On 5 Laravel applications, each new finding is read by hand, and the false findings are at most 1 in 5.
- What the owner sees: `security:check` names update and destroy actions that check no ownership.

## Tradeoffs & risks

- A global scope (tenancy) or a route model binding scoped by `scopeBindings()` can authorize with no visible call:
  accept `->scopeBindings()` and a model with a tenant global scope, or make the check `--strict` only.
- The 18 measured actions are not proven bugs: the regex scan is rough, and some routes carry `can:`.

## How to work on this

1. Read the two router-walk checks named above, then write the check.
2. Write the tests (a change to this package gets its tests) and run `vendor/bin/pest tests/MissingAuthorizationTest.php`.
3. Break each accepted shape in a proof copy and see a test fail.
4. Scan 5 applications, read each finding, and lower the severity or tune the shapes when false findings pass 1 in 5.
