# Writing Custom Security Checks

`laravel-security-check` automatically discovers custom check classes inside your Laravel application — no manual registration is required.

---

## 1. Where Custom Checks Live

By default (`config/security-check.php`):

```php
'checks_path' => 'app/SecurityChecks',
'checks_namespace' => 'App\\SecurityChecks',
```

Every non-abstract class under `app/SecurityChecks/` implementing `Olgun\SecurityCheck\Check` is discovered by `CheckRegistry`, listed by `--list`, explainable via `--explain=<check>`, filterable with `--only` / `--except`, and included in SARIF, JSON, Markdown, and JUnit reports.

---

## 2. File Check Example (`BaseFileCheck`)

Extend `BaseFileCheck` whenever your check scans source files. You automatically get:

- Single-pass Visitor execution (shared hot file reads & masked lines)
- Automatic `--cache` support via `ResultCache`
- Automatic `--diff` and `--staged` file scoping
- Automatic machine check name derived from the class name (`NoDirectStripeCharge` -> `no-direct-stripe-charge`)

```php
<?php

declare(strict_types=1);

namespace App\SecurityChecks;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Billing charges must go through BillingService rather than raw Stripe SDK calls in controllers. */
final class NoDirectStripeCharge extends BaseFileCheck
{
    public function group(): string
    {
        return 'code';
    }

    public function files(Context $context): array
    {
        return $context->files->list(['app/Http/Controllers'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        // Fast raw pre-check avoids tokenizing files that cannot match.
        if (! str_contains($context->files->text($file), 'Stripe')) {
            return [];
        }

        $rawLines = $context->files->lines($file);
        $out = [];

        // Always inspect masked lines so comments never trigger false findings.
        foreach ($context->files->phpLines($file) as $i => $line) {
            if (preg_match('/->charges->create\s*\(/', $line) === 1) {
                $out[] = $this->finding(
                    Severity::High,
                    'Direct Stripe charge call in a controller bypasses BillingService idempotency and audit checks.',
                    'Delegate charges to App\\Services\\BillingService::charge() instead.',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
```

Run it directly:

```bash
php artisan security:check --only=no-direct-stripe-charge
php artisan security:check --explain=no-direct-stripe-charge
```

---

## 3. Non-File Check Example (`BaseCheck`)

For config, route, or runtime checks, extend `BaseCheck` and override `appliesToDiff()` so `--diff` / `--staged` runs skip the check unless relevant files changed. When such a check looks for a protection anywhere in the app (a limiter, a header, a provider call), read the candidates with `$context->files->listAll()`, not `list()`: under `--diff`, `list()` holds only the changed files, so a protection in an unchanged file would not count.

```php
<?php

declare(strict_types=1);

namespace App\SecurityChecks;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Production mail transport must not use the log or array driver. */
final class ProductionMailTransport extends BaseCheck
{
    public function group(): string
    {
        return 'config';
    }

    public function appliesToDiff(array $changedFiles): bool
    {
        return self::anyPathPrefix($changedFiles, ['config/mail.php']);
    }

    public function run(Context $context): array
    {
        if (! $context->production()) {
            return [];
        }
        $mailer = (string) $context->config('mail.default', '');
        if (in_array($mailer, ['log', 'array'], true)) {
            return [$this->finding(
                Severity::Medium,
                "Production mail.default is set to '{$mailer}': transactional security emails will not be delivered.",
                'Configure an SMTP, SES, Postmark, or Resend mailer for production.',
                'config/mail.php',
            )];
        }

        return [];
    }
}
```

---

## 4. Check Rules & Best Practices

1. **Read-only only**: never write files, dispatch jobs, or touch databases.
2. **Pre-filter with `str_contains()`** on `$context->files->text($file)` before calling `phpLines()`, `bladeLines()`, `jsLines()`, or `phpTaint()`.
3. **Use `TaintTracker`**: call `$taintMap = $context->files->phpTaint($file)` and `TaintTracker::containsAnyVar($expr, $taintMap[$i] ?? [])` when checking user-controlled variables.
4. **Gate ecosystem checks in `applies(Context $context)`** so apps without Filament, Octane, GraphQL, or Livewire skip them cleanly.
5. **Write both positive and negative Pest tests** proving vulnerable shapes are flagged and sanitized/safe shapes return `[]`.
