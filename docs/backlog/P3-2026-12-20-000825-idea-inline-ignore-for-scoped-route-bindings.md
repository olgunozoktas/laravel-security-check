# (idea) An Inline Ignore Cannot Reach a `scoped-route-bindings` Finding

Created: 2026-12-20 00:08:25
Priority: **P3** (an accepted finding can be hidden today only by a baseline, by `ignore_paths` for all routes, or by `disabled_checks` for the whole check; no result is wrong)
GitHub Issue: [#72](https://github.com/olgunozoktas/laravel-security-check/issues/72)
Tags: idea, back-end, security
Group: Code checks
Need: read from the code on `dev` (v0.4.5): `ScopedRouteBindings::run()` gives each finding the file `'routes'` and no line, and `IgnoreFilter::evaluateInlineIgnore()` returns `'none'` at once for a finding with no line. So no `security-check:ignore` comment can reach a `scoped-route-bindings` finding, also for a route that disables scoped bindings on purpose because its controller authorizes the child.
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

A route such as this one disables scoped bindings on purpose, because the controller checks that the child belongs to the parent:

```php
Route::put('/posts/{post}/comments/{comment}', [CommentController::class, 'update'])
    ->withoutScopedBindings();
```

The check reports a Medium finding for it. That is correct as a warning. But after a review, the team cannot accept this one finding where the code is:

- The finding has the file `routes` (no real file) and no line.
- `IgnoreFilter::evaluateInlineIgnore()` returns `'none'` when `$finding->line` is `null`, so a comment `// security-check:ignore[scoped-route-bindings] the controller authorizes the child` above the route or above the controller method has no effect.
- The only ways left are a baseline file, `ignore_paths` with `routes`, or `disabled_checks` with `scoped-route-bindings`. The second hides every finding of every route, also a new one; the third turns off the whole check.

Expected: the finding names a real file and line, so that one inline ignore, with its reason, accepts one route.

## Context and token budget

- Required context: `src/Checks/Database/ScopedRouteBindings.php`, `src/IgnoreFilter.php`, `src/Checks/Code/SensitiveEndpointThrottle.php` (it already reads a route's action with `ReflectionFunction` and `ReflectionClass`), `tests/DatabaseChecksTest.php`.
- Excluded context: the other checks, the formatters, the baseline code.
- Estimated context pack: approximately 8k tokens (estimated: UTF-8 bytes / 4 over the four files above, not measured).
- Estimated delivery budget: S, 1–2 loop cycles and 15k–30k total tokens.
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [ ] [back-end] **Give the finding the place of the route's action.** In `ScopedRouteBindings::run()`, read the route's `uses` action:
  - a controller method: the file of the class (`ReflectionMethod::getFileName()`, relative to the base path) and the line of the method (`getStartLine()`);
  - a closure: `ReflectionFunction::getFileName()` and `getStartLine()`;
  - anything else (an invokable string that does not resolve, a view route): keep `'routes'` and no line, as now.
  - Tests in `tests/DatabaseChecksTest.php`: a controller route and a closure route give a real file and line; an unknown action keeps `routes`.
- [ ] [back-end] **Accept an inline ignore at that place.** With the file and line set, `IgnoreFilter` already reads the comment on the line or on the line above. Prove it: a test with `// security-check:ignore[scoped-route-bindings] <reason>` above the controller method has no finding; the same test with no comment has the Medium finding. In `--strict`, a comment with no reason gives `inline-ignore-reason`.
- [ ] [docs] **Tell users.** In `README.md`, under the inline ignore section, add one example for a route finding: the comment goes above the controller method (or the closure). Add a line under `## [Unreleased]` in `CHANGELOG.md`.

## Acceptance

- `vendor/bin/pest --filter="scoped route bindings"` passes, with the cases of the two first items (the new test names contain "scoped route bindings").
- The old tests that name the check pass unchanged: `vendor/bin/pest tests/DatabaseChecksTest.php tests/StrictAndEngineTest.php`.
- `php artisan security:check --only=scoped-route-bindings --json` on a test application prints a `file` that ends in `.php` and a `line` that is a number for a controller route.
- The owner sees: one comment above a controller method accepts one route's finding, and the other routes still report.

## Tradeoffs & risks

- A baseline entry made before this change names the file `routes`. After it, the finding has another file, so an old baseline entry no longer matches it, and the finding shows again once. Say this in the CHANGELOG line.
- The place is the controller method, not the route line. The route line has no source location in Laravel's router; the method is where the ownership check lives, so the reason fits there.

## How to work on this

Start with [`docs/backlog/P3-2026-12-20-000825-idea-inline-ignore-for-scoped-route-bindings.md`](P3-2026-12-20-000825-idea-inline-ignore-for-scoped-route-bindings.md), after the owner's `go`. Read `SensitiveEndpointThrottle` for the way it resolves a route's action, and reuse that code (move it to one helper when two checks need it). A change to this package gets its tests: write them, run them with `vendor/bin/pest --filter="scoped route bindings"`, and break the new place lookup once. Before the push, check that no file, commit message or PR text holds a local path, a secret or the name of a private application, and open the PR to `dev`.
