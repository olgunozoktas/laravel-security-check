# Limit the Livewire Sort Rule of dynamic-sql-identifiers to Livewire Components

Created: 2026-12-04 00:06:22
Priority: **P2** (a false Medium finding on safe code; not P1, because the finding is noise, not a missed risk)
GitHub Issue: [#34](https://github.com/olgunozoktas/laravel-security-check/issues/34)
Done: 2026-12-05 — fixed with tests on branch `fix/five-false-findings` (PR to `dev`); ships in v0.4.2
Tags: back-end, security, go
Approved: 2026-12-05 (the owner's go)
Group: Code checks
Need: measured 2026-12-03 23:19 UTC: a full `security:check` scan of one Laravel 13 application reported 1 `dynamic-sql-identifiers` finding "Livewire property $this->… is passed as a SQL sort/group identifier" on a `readonly` class that is not a Livewire component; read by hand, it is false. Source: `src/Checks/Database/DynamicSqlIdentifiers.php`, constant `LIVEWIRE_SORT` and the third branch of `checkFile()`, which run on every PHP file under `app/` and `routes/`.
Size: S
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

`dynamic-sql-identifiers` reports a request value that reaches a SQL identifier (`orderBy`, `groupBy`, a table
name). Its third rule, `LIVEWIRE_SORT`, reports `orderBy($this->prop)`, `orderByDesc($this->prop)` and
`groupBy($this->prop)` with no allow-list (`in_array(`, `match (`, `Rule::in`, `allowed`) in the 12 lines before it.
The reason is correct for a Livewire component: the browser can set a public property.

The rule does not check that the file is a Livewire component, or that the property is one that the browser can set.
So it reports, for example:

```php
final readonly class PostQuery
{
    public function __construct(private string $sortColumn) {}

    public function get(): Collection
    {
        return Post::query()->orderBy($this->sortColumn)->get();
    }
}
```

Here `$this->sortColumn` comes from the code that builds the class, not from a browser. Livewire lets the browser set
only a **public** property of a component that is not marked `#[Locked]` (and is not `readonly`). A `protected` or
`private` property, a `readonly` property, a `#[Locked]` property and a `#[Computed]` method are not browser-writable.

The existing test "reports request-controlled SQL column, table and direction identifiers and accepts allow-listed
columns" in `tests/DatabaseChecksTest.php` puts the Livewire line in `app/Http/C.php`, which is not a component: the
test must change with the fix.

## Context and token budget

- Required context: `src/Checks/Database/DynamicSqlIdentifiers.php`, the test named above in
  `tests/DatabaseChecksTest.php`, and how other checks find a Livewire component (`grep -rn "Livewire\\\\Component\|extends Component" src/`).
- Excluded context: the other database checks, the taint tracker (`src/TaintTracker.php`) and the engine.
- Estimated context pack: approximately 5k tokens (estimated: UTF-8 bytes / 4 over the check, 4,815 bytes measured
  2026-12-04, and the one test).
- Estimated delivery budget: S, 1 loop cycle and 15k–30k total tokens.
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [x] **Run the `LIVEWIRE_SORT` rule only in a Livewire component** in
  `src/Checks/Database/DynamicSqlIdentifiers.php::checkFile()`: the file has a class that extends
  `Livewire\Component` (an imported `Component`, or the full name), or it is a Volt or single-file component
  (`new class extends Component`). Reuse a helper of another Livewire check if one exists; else add one private method.
- [x] **Report only a browser-writable property:** find the declaration of `$m[1]` in the file. Report it only when it
  is `public`, not `readonly`, and has no `#[Locked]` attribute on it or on the class. A property with no declaration
  in the file (a trait, a parent class) still gives the finding, as now.
- [x] **Add a CHANGELOG line** under `[Unreleased]` → `Fixed`: "dynamic-sql-identifiers: the Livewire sort rule no
  longer reports classes that are not Livewire components, or properties that the browser cannot set."
- [x] **Change the tests in `tests/DatabaseChecksTest.php`:** move the `orderBy($this->sortField)` bad case into a
  Livewire component file (`app/Livewire/Posts.php`, `class Posts extends Component` with
  `public string $sortField`). Add no-finding cases: the `final readonly` class above; a component with
  `protected string $sortField`; a component with `#[Locked] public string $sortField`.

## Acceptance

- `vendor/bin/pest tests/DatabaseChecksTest.php --filter="SQL column, table and direction"` passes, plus the new cases (run each new test by its name).
- `php artisan security:check --only=dynamic-sql-identifiers` on a Laravel application with the `final readonly`
  class above prints no finding for it; a Livewire component with `public string $sortField` and
  `orderBy($this->sortField)` with no allow-list still prints one Medium finding.
- What the owner sees: the scan stops reporting "Livewire property" findings on service classes.

## Tradeoffs & risks

- A component that inherits from a project base class (`class Posts extends BaseTable`, where `BaseTable extends
  Component`) is not seen as a component by a single-file read. Accept a class whose parent name ends in
  `Component`, or whose file is under `app/Livewire/` or `app/Http/Livewire/`, to keep these findings.
- A property declared in a trait or a parent class is not visible: the rule keeps reporting it (the safe side).

## How to work on this

1. Read the check and the test named under "Required context".
2. Change the check and add the CHANGELOG line, as the Items say.
3. Change and add the tests (a change to this package gets its tests), then run
   `vendor/bin/pest tests/DatabaseChecksTest.php --filter="<each changed or new test name>"`.
4. Break the fix in a proof copy (remove the component test) and see a test fail.
5. Open the PR to `dev` for [`docs/backlog/P2-2026-12-04-000622-livewire-sort-rule-outside-livewire.md`](P2-2026-12-04-000622-livewire-sort-rule-outside-livewire.md).
