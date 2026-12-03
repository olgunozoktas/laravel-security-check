---
name: laravel-security-check
description: 'ACTIVATE when you run, read or set up olgunozoktas/laravel-security-check (`php artisan security:check`) in a Laravel app: a security check before a commit, a merge or a release; findings to triage or fix; config/security-check.php (public_routes, ignore_paths, safe_raw_output, disabled_checks); an inline `security-check:ignore` comment; a baseline for an old app; `--diff`/`--staged` scans; SARIF, GitHub, Markdown or JUnit output in CI; a custom check in app/SecurityChecks. Also activate when the user asks "is this app secure", "check for security issues", or "run the security check", or when a CI job fails on security:check. Do NOT activate for composer audit alone, a manual pen test, or Laravel auth setup.'
license: MIT
metadata:
  author: olgunozoktas
---

# Laravel Security Check

`php artisan security:check` is a static and runtime security scanner for Laravel apps (PHP, Blade, Livewire, Alpine,
Inertia, JS/TS, React, Vue, Svelte, config, database, dependencies). It reads the app and changes nothing. Each finding
has a severity, `file:line`, a CWE and OWASP id, and a fix. No AI runs: the same code gives the same findings.

## When to run it

- **Before a commit, a merge or a release** of code that touches routes, controllers, Livewire components, Blade
  views, config, models, migrations or frontend code. Use `--diff=<base branch>` for a pull request: it scans only
  the changed files, so it takes about a second.
- **When the user asks** whether the app is secure, or asks for a security review: run the whole scan first, then read
  the code of each finding. The scan finds the shapes; your reading decides if each is a real bug.
- **After you fix a finding**: run the same command again, and show that the finding is gone.

## Install

```bash
composer require --dev olgunozoktas/laravel-security-check
php artisan vendor:publish --tag=security-check-config   # only when you need to change the config
```

The service provider registers itself. The package needs PHP 8.3+ and Laravel 12 or 13.

## Run it

```bash
php artisan security:check                          # all checks; exit 1 when a finding is medium or higher
php artisan security:check --diff=origin/main       # only files changed against a git ref (pull requests)
php artisan security:check --staged                 # only staged files (a pre-commit hook)
php artisan security:check --only=code,livewire     # groups or check names; --except= removes them
php artisan security:check --fail-on=high           # the lowest severity that exits 1 (high, medium, low, info)
php artisan security:check --strict                 # more checks, Low defense-in-depth findings become Medium
php artisan security:check --offline                # skip composer audit and npm audit (no network)
php artisan security:check --json                   # machine-readable output; read it when you parse findings
php artisan security:check --explain=raw-sql        # CWE, OWASP, a bad and a good example for one check
php artisan security:check --list                   # every check, with its group and CWE
php artisan security:check --cache                  # reuse results of unchanged files (repeat runs)
```

Exit codes: `0` = no finding at or above `--fail-on`; `1` = a finding at or above `--fail-on`; `2` = a bad option, or
the app did not boot. Treat `2` as a broken run, not as a pass.

Groups: `config`, `database`, `code`, `livewire`, `alpine`, `frontend`, `dependencies`.

## Read the findings — the triage loop

A finding is a **candidate, not a verdict**. The scanner sees the code shape, not every runtime data flow. For each
finding, highest severity first:

1. **Open the file at the line**, and read the whole method or template around it.
2. **Run `--explain=<check>`** when the check name is new to you: it shows the bad shape and the safe fix.
3. **Decide which of three it is**, and act:
   - **A real problem** → fix the code. Prefer the fix that the finding names (bind SQL parameters, `@js()` in Alpine
     expressions, `#[Locked]` on a Livewire id, `throttle` on a login route, `preg_quote()` in a pattern). Run the
     scan again.
   - **Safe on purpose, in one place** → add an inline ignore with a reason (see below). Write the reason as the proof:
     what makes this line safe.
   - **Safe on purpose, everywhere in this app** (a public webhook route, a helper that sanitizes) → put it in
     `config/security-check.php` (`public_routes`, `safe_raw_output`, `safe_url_functions`, `ignore_paths`,
     `disabled_checks`). This keeps the code clean and the decision in one reviewed file.
4. **Report what you did**: the command, the counts by severity before and after, each fix, and each ignore with its
   reason. Do not hide a finding to make the exit code 0: an ignore without a real reason removes the only signal.

Severity meaning:

- `high`: a live vulnerability when the shape matches reality (SQL or command injection, unsafe `unserialize`, an
  open Horizon or Telescope, a leaked secret, an unsigned webhook, an unguarded Livewire action).
- `medium`: dangerous with untrusted input or a misconfiguration (raw `{!! !!}`, Alpine expression injection,
  `v-html`, `dangerouslySetInnerHTML`, Markdown with raw HTML, weak password rules).
- `low`: defense in depth or "confirm the intent" (a public POST route, missing security headers, `$guarded = []`).
  `--strict` raises 17 of these checks to `medium`.
- `info`: an audit that could not run (no network, no `npm`). It is not a pass for that check.
- A check that throws is reported as `medium` ("The check failed: …"), never as a silent pass.

## Inline ignores

Put the directive in a real comment on the line, or on the line above. Markers inside strings do not count.

```php
// security-check:ignore[raw-sql] $column comes from the match() allow-list above
$query->orderByRaw("$column DESC");

// security-check:ignore-until(2027-01-15)[mass-assignment] legacy model, $fillable comes in the billing rewrite
protected $guarded = [];
```

```blade
{{-- security-check:ignore[unescaped-blade] HTMLPurifier cleans $html in PostPresenter --}}
{!! $html !!}
```

`ignore-until(YYYY-MM-DD)` stops working after its date and reports `inline-ignore-expired`. In `--strict` mode each
ignore must have a reason (`inline-ignore-reason`).

## An old app with many findings: the baseline

When the first scan of an existing app shows many findings, do not fix or ignore them all in one change. Record them,
and make CI fail only on new findings:

```bash
php artisan security:check --generate-baseline=security-baseline.json   # writes the file, exits 0
php artisan security:check --baseline=security-baseline.json            # new findings only
```

Commit the baseline file. Fix its entries over time; the report counts stale entries (findings that are fixed now),
and `--generate-baseline` again writes a file without them. Read the stale count of a full scan: a `--diff` scan
counts only the entries of the files that it read. A baseline hides the old findings from CI, not from the team: say how many it holds.

## CI

```yaml
# GitHub Code Scanning (findings appear on the Security tab and on the PR)
- run: php artisan security:check --strict --offline --format=sarif > security.sarif
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: security.sarif

# A fast pull-request gate with annotations on the changed lines
- run: php artisan security:check --diff=origin/${{ github.base_ref }} --format=github
```

Other formats: `--format=markdown` (a PR comment table), `--format=junit` (GitLab, Jenkins, CircleCI, Azure
DevOps), `--format=json`. Fetch the base branch first (`git fetch origin <base> --depth=1`) so that `--diff` has a ref.
Use `--offline` when the CI runner has no network; then run `composer audit` in a separate job.

## Config keys (`config/security-check.php`)

| Key | Use it for |
|---|---|
| `public_routes` | State-changing routes that are public on purpose (`Str::is()` patterns): webhooks, login forms. |
| `safe_raw_output` | A regex of `{!! !!}` expressions that are HTML on purpose (already sanitized). |
| `safe_alpine_expressions` | Server-built Alpine expressions that are code on purpose (exact strings, or `expression => reason`). |
| `safe_url_functions` | JS sanitizer names that make an Alpine `:href`/`:src` safe (for example `['safeUrl']`). |
| `ignore_paths` | Path globs whose findings are ignored (generated code, vendored copies). |
| `disabled_checks` | Check names or groups that do not apply to this app. Say why in a comment beside each. |
| `frontend_paths` | Folders with JS, TS, React, Vue and Svelte files. |
| `checks_path` / `checks_namespace` | The app's own checks (default `app/SecurityChecks`, `App\SecurityChecks`). |
| `cache_path` | The `--cache` file. A change of config, `--strict`, the package or your own checks clears it. |

## The app's own checks

A rule that only this app has (for example "charges go through BillingService, never the Stripe SDK in a controller")
can be a check. Put one class in `app/SecurityChecks/` that extends `Olgun\SecurityCheck\BaseFileCheck` (for a scan
of source files) or `Olgun\SecurityCheck\BaseCheck` (for config or routes). The registry finds it; nothing is
registered by hand. Its name comes from the class (`NoDirectStripeCharge` → `no-direct-stripe-charge`), and it works
with `--only`, `--list`, `--diff`, `--cache` and every output format.

```php
namespace App\SecurityChecks;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Billing charges go through BillingService, not the raw Stripe SDK in controllers. */
final class NoDirectStripeCharge extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app/Http/Controllers'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $out = [];
        foreach ($context->files->phpLines($file) as $i => $line) {   // comments are already removed
            if (str_contains($line, '->charges->create(')) {
                $out[] = $this->finding(Severity::Medium, 'A controller charges with the Stripe SDK.', 'Call BillingService::charge().', $file, $i + 1, $line);
            }
        }

        return $out;
    }
}
```

Use `phpLines()` (comments removed) rather than `lines()`, so that a commented-out call gives no finding. Write a
test for the check: a bad file gives the finding, a good file gives none.

## Common mistakes

- **Reading the exit code only.** `0` with `--fail-on=high` still can hide medium findings. Read the report.
- **`--diff` without the base ref in the clone.** The scan exits `2`. Fetch the ref first.
- **`--diff` with 0 changed files.** stderr says "0 files changed, so nothing was scanned", and the exit code is
  `0`. That is not a pass: the branch is not checked out, or the ref is wrong. Check out the branch, or run the full
  scan and say so.
- **Ignoring a finding because the input "looks internal".** Check where the value comes from: a route parameter, a
  query string, a Livewire public property and a model column that a user can edit are all user input.
- **Running only `--offline`.** Then no dependency advisory is checked. Run the network audits somewhere (CI or local).
