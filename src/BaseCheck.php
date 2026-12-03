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

    /**
     * Whether a non-FileCheck is relevant when scanning an explicit `--diff` / `--staged` file set.
     *
     * @param  list<string>  $changedFiles
     */
    public function appliesToDiff(array $changedFiles): bool
    {
        if ($changedFiles === []) {
            return false;
        }

        return match ($this->group()) {
            'config' => self::anyPathPrefix($changedFiles, ['config/', 'bootstrap/', 'public/', 'app/Http/Middleware/', 'composer.json']),
            'dependencies' => self::anyPathPrefix($changedFiles, ['composer.json', 'composer.lock', 'package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock']),
            'database' => self::anyPathPrefix($changedFiles, ['config/database.php', 'database/', 'routes/', 'app/Providers/']),
            'livewire' => self::anyPathPrefix($changedFiles, ['config/livewire.php', 'routes/', 'bootstrap/', 'app/Livewire/', 'app/Http/Livewire/', 'resources/views/']),
            'frontend', 'alpine' => self::anyPathPrefix($changedFiles, ['resources/', 'app/Http/Middleware/', 'vite.config', '.env']),
            default => self::anyPathPrefix($changedFiles, ['routes/', 'bootstrap/', 'app/', 'config/', 'database/', 'resources/']),
        };
    }

    /**
     * @param  list<string>  $paths
     * @param  list<string>  $prefixes
     */
    protected static function anyPathPrefix(array $paths, array $prefixes): bool
    {
        foreach ($paths as $path) {
            foreach ($prefixes as $prefix) {
                if (str_starts_with($path, $prefix)) {
                    return true;
                }
            }
        }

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
