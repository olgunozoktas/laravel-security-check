# False path-traversal Finding When a Same-Class Helper Returns Only a Contained realpath()

Created: 2026-12-10 06:26:23
Priority: **P2** (a false High finding on safe code; not P1, because the finding is noise, not a missed risk)
GitHub Issue: [#64](https://github.com/olgunozoktas/laravel-security-check/issues/64)
Tags: back-end, security, bug
Group: Code checks
Need: measured 2026-12-10 with v0.4.4: a full `security:check` scan of one Laravel application reported 1 High `path-traversal` finding on the shape below; read by hand, it is false. Source: `TaintTracker::taintMap()` marks `$path` as tainted because the right side `$this->pathFor($slug)` holds the tainted `$slug`, and the slug guard and the containment test are inside the helper, which the tracker does not read. `PathTraversal::checkFile()` skips a sink line only when that same line calls `basename()` or `realpath()`.
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

`path-traversal` (`src/Checks/Code/PathTraversal.php`) reports a High finding when a filesystem or `Storage` call takes
a path that comes from request input, directly or through a tainted variable. A common safe pattern puts the path check
in a private helper of the same class, and the action only reads the result:

```php
public function show(): View
{
    $slug = request()->string('doc', 'index')->toString();
    $path = $this->pathFor($slug);

    abort_if($path === null, 404);

    $markdown = File::get($path);   // reported: High path-traversal
    // ...
}

private function pathFor(string $slug): ?string
{
    if (preg_match('/^[A-Za-z0-9][A-Za-z0-9_-]*$/', $slug) !== 1) {
        return null;
    }

    $base = realpath(base_path('docs'));
    $real = realpath(base_path('docs/'.$slug.'.md'));

    if ($base === false || $real === false) {
        return null;
    }

    return dirname($real) === $base ? $real : null;
}
```

The helper is the fix that the finding itself asks for ("verify realpath($full) stays inside the intended base
directory"). The result that we expect: no finding. The result that we get: 1 High finding on the `File::get($path)`
line. The developer then must suppress a finding on correct code, and a reader of the report trusts the next High
finding less.

What is missing: the check does not know that a variable which gets its value from a same-class helper is clean when
that helper returns only a `realpath()` result that passed a containment test against a base directory (or `null`,
`false`, or an abort).

## Context and token budget

- Required context: `src/Checks/Code/PathTraversal.php`, `src/TaintTracker.php`, `src/SourceFiles.php` (only `phpLines()`, `phpTaint()` and `text()`), the path-traversal tests (`grep -n "PathTraversal" tests/*.php`: `tests/CheckAccuracyTest.php`, `tests/CodeChecksTest.php`, `tests/StrictAndEngineTest.php`)
- Excluded context: the other checks in `src/Checks/` (they share `TaintTracker`, but this change must not change their taint), the formatters, `src/SecurityStandards.php`
- Estimated context pack: approximately 9k tokens, UTF-8 bytes / 4 over the source and test files named above (34,895 bytes measured 2026-12-10, without `src/SourceFiles.php`)
- Estimated delivery budget: S, 1 loop cycle and 15k–30k total tokens
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [ ] **Find the containment helpers of a file.** Add a small class (for example `src/Checks/Code/PathContainmentHelpers.php`) that reads the masked PHP lines of one file and returns the names of its methods whose body (a) calls `realpath(` and (b) compares that result with a base path by one of these tests: `dirname($real) === $base` (or `!==`), `str_starts_with($real, $base`, `Str::startsWith($real, $base`, or `strpos($real, $base) === 0`. A method that returns the raw input on any path is not a helper.
  - Touchpoints: the new class; `src/Checks/Code/PathTraversal.php` calls it once for each file that passes the cheap word gate at the top of `checkFile()`.
  - Tests: a method with each of the four tests is found; a method with `realpath()` and no compare is not found; a method with a compare on the raw input (not on the `realpath()` result) is not found.
- [ ] **Treat a variable from such a helper as clean in `path-traversal` only.** In `PathTraversal::checkFile()`, a variable that the same function scope assigns from `$this->name(…)`, `self::name(…)` or `static::name(…)`, where `name` is a containment helper of the same file, is removed from the tainted set of the sink line. A new assignment of that variable from request input makes it tainted again. Do not change `TaintTracker::SANITIZER`: SQL, SSRF and command checks must keep their taint.
  - Touchpoints: `src/Checks/Code/PathTraversal.php`.
  - Tests: the shape in Context gives no finding; the same shape with `$other->pathFor($slug)` (another object) still gives 1 High finding; a helper with `realpath()` but no containment test still gives 1 High finding; the existing path-traversal tests pass unchanged.
- [ ] **Tell users.** Add a `### Fixed` line under `## [Unreleased]` in `CHANGELOG.md`: a same-class helper that returns only a contained `realpath()` result clears the `path-traversal` finding.
  - Ship-it-fully: the remedy text of the finding does not change; the README check table needs no change.

## Acceptance

- `vendor/bin/pest tests/CheckAccuracyTest.php --filter="containment helper"` passes, with the cases that the Items name (the new test name contains "containment helper").
- `vendor/bin/pest tests/CheckAccuracyTest.php tests/CodeChecksTest.php tests/StrictAndEngineTest.php --filter="path|traversal|taint"` passes: the old path-traversal cases do not change.
- `php artisan security:check --only=path-traversal` on a Laravel application with the shape in Context prints no finding; with `File::get(base_path('docs/'.$slug.'.md'))` in place of the helper call, it prints 1 High finding.
- What the owner sees: the scan stops reporting the safe helper pattern that its own remedy text asks for.

## Tradeoffs & risks

- A helper with a weak compare (for example `str_starts_with($real, $base)` where `$base` has no trailing `/`, so `/docs-private` passes for `/docs`) clears the finding. Accept it: the same weakness exists when the code calls `realpath()` on the sink line, which the check already skips. A stricter rule for the trailing separator can be a later item.
- Out of scope: helpers in another class or a trait (the check reads one file at a time), and a strict slug regex alone without `realpath()` (a regex that allows `.` or `/` is not safe, and the check cannot judge every regex).
- The helper scan adds one pass over the masked lines of each file that passes the word gate. That is small next to the existing per-line work; measure with `--profile` if a large application gets slower.

## How to work on this

1. Read the files named under "Required context".
2. Write the helper finder, then the change in `PathTraversal::checkFile()`, as the Items say. Keep `TaintTracker` as it is.
3. Add the test cases (a change to this package gets its tests), then run
   `vendor/bin/pest tests/CheckAccuracyTest.php --filter="containment helper"` and the old path-traversal tests (the second Acceptance line).
4. Break the fix in a proof copy (make the finder return no method) and see the new test fail.
5. Add the CHANGELOG line, run `public-scan --repo laravel-security-check --head-only`, and open the PR to `dev` for [`docs/backlog/P2-2026-12-10-062623-path-traversal-containment-helper.md`](P2-2026-12-10-062623-path-traversal-containment-helper.md).
