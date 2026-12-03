<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

use ReflectionClass;

/**
 * Template Method base for checks: derives the machine name from the class, exposes docblock summary for `--list`,
 * marks whether network is required, and builds Findings cleanly.
 */
abstract class BaseCheck implements Check
{
    public function name(): string
    {
        $short = substr((string) strrchr('\\'.static::class, '\\'), 1);

        return strtolower((string) preg_replace('/(?<!^)[A-Z]/', '-$0', $short));
    }

    public function applies(Context $context): bool
    {
        return true;
    }

    /** Override to true for checks that query external advisory services (skipped when `--offline` is set). */
    public function requiresNetwork(): bool
    {
        return false;
    }

    /** First sentence of the class docblock, shown by `--list`. */
    public function summary(): string
    {
        $doc = (new ReflectionClass($this))->getDocComment();
        if (! is_string($doc)) {
            return '';
        }
        $clean = trim((string) preg_replace('/^\/\*\*|\*\/$|^\s*\*\s?/m', '', $doc));
        $first = strtok($clean, "\n");

        return is_string($first) ? trim($first) : '';
    }

    protected function finding(Severity $severity, string $message, string $remedy, ?string $file = null, ?int $line = null, ?string $code = null): Finding
    {
        return new Finding($this->name(), $severity, $message, $remedy, $file, $line, $code === null ? null : mb_substr(trim($code), 0, 200));
    }
}
