<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Facade that coordinates check discovery, filtering (`--only`, `--except`, `disabled_checks`, `--offline`, `--strict`),
 * Visitor execution with optional ResultCache, inline/path suppression, baseline filtering, timing and report creation.
 */
final class Runner
{
    /** Defense-in-depth checks whose Low findings are elevated to Medium in `--strict` mode. */
    private const STRICT_ELEVATED = [
        'auth-config',
        'database-config-hardening',
        'dependency-lockfiles',
        'file-upload-config',
        'graphql-security',
        'insecure-iframe',
        'mass-assignment',
        'post-message-origin',
        'security-headers',
        'sensitive-columns-exposure',
        'sensitive-endpoint-throttle',
        'subresource-integrity',
        'trusted-hosts',
        'trusted-proxies',
        'unsafe-target-blank',
        'unvalidated-uploads',
        'url-binding',
    ];

    public function __construct(
        private readonly CheckRegistry $registry = new CheckRegistry(),
        private readonly IgnoreFilter $ignore = new IgnoreFilter(),
    ) {}

    /**
     * @param  list<string>  $only  Groups or check names to include (empty = all)
     * @param  list<string>  $except  Groups or check names to exclude
     */
    public function run(
        Context $context,
        array $only = [],
        array $except = [],
        ?Baseline $baseline = null,
        ?ResultCache $cache = null,
    ): Report {
        $started = hrtime(true);
        $checks = $this->select($context, $only, $except);
        $jit = self::enablePcreJit();
        try {
            [$rawFindings, $skipped] = $this->registry->run($checks, $context, $cache);
        } finally {
            if ($jit !== false) {
                ini_set('pcre.jit', $jit);
            }
        }
        if ($context->strict) {
            $rawFindings = $this->applyStrictElevation($rawFindings);
        }
        [$findings, $suppressed] = $this->ignore->filter($rawFindings, $context);
        $baselined = 0;
        $staleBaseline = 0;
        if ($baseline !== null) {
            [$findings, $baselined, $staleBaseline] = $baseline->filter($findings, $context->onlyFiles);
        }
        usort($findings, static fn (Finding $a, Finding $b): int => [$b->severity->rank(), $a->check, $a->file ?? '', $a->line ?? 0] <=> [$a->severity->rank(), $b->check, $b->file ?? '', $b->line ?? 0]);
        $durationMs = (int) round((hrtime(true) - $started) / 1_000_000);

        return new Report(
            $findings,
            $skipped,
            count($checks),
            $context->files->count(),
            $context->files->largeCount(),
            $suppressed,
            $durationMs,
            $baselined,
            $staleBaseline,
            $this->registry->lastTimings(),
            $cache?->hits() ?? 0,
            $cache?->misses() ?? 0,
            $this->registry->lastShared(),
            $this->registry->lastSharedCounts(),
        );
    }

    /**
     * @param  list<string>  $only
     * @param  list<string>  $except
     * @return list<Check>
     */
    public function select(Context $context, array $only = [], array $except = []): array
    {
        $checks = $this->registry->all($context);
        $disabled = array_values(array_filter(array_map('strval', (array) $context->config('security-check.disabled_checks', []))));
        $excluded = array_values(array_unique([...$disabled, ...$except]));

        if ($only !== []) {
            $checks = array_values(array_filter(
                $checks,
                static fn (Check $c): bool => in_array($c->group(), $only, true) || in_array($c->name(), $only, true),
            ));
        }
        if ($excluded !== []) {
            $checks = array_values(array_filter(
                $checks,
                static fn (Check $c): bool => ! in_array($c->group(), $excluded, true) && ! in_array($c->name(), $excluded, true),
            ));
        }

        return $checks;
    }

    /** @return list<Check> */
    public function listChecks(Context $context): array
    {
        return $this->registry->all($context);
    }

    public function findCheck(Context $context, string $name): ?Check
    {
        $needle = strtolower(trim($name));
        foreach ($this->registry->all($context) as $check) {
            if ($check->name() === $needle) {
                return $check;
            }
        }

        return null;
    }

    /**
     * Turns the PCRE JIT on for the scan when the PHP build has it but its ini turns it off (the checks are regular
     * expressions: the JIT makes a scan about 2.4x faster, with the same findings). The probe match runs silent, so a
     * system that refuses JIT memory gets PHP's own fallback to the interpreter, never a warning.
     *
     * @return string|false the old ini value to restore, or false when nothing changed
     */
    public static function enablePcreJit(): string|false
    {
        $old = ini_get('pcre.jit');
        if ($old === false || $old === '1' || ! defined('PCRE_JIT_SUPPORT') || PCRE_JIT_SUPPORT !== true) {
            return false;
        }
        if (ini_set('pcre.jit', '1') === false) {
            return false;
        }
        @preg_match('/security-check-jit-probe/', '');

        return $old;
    }

    /**
     * @param  list<Finding>  $findings
     * @return list<Finding>
     */
    private function applyStrictElevation(array $findings): array
    {
        return array_map(static function (Finding $f): Finding {
            if ($f->severity === Severity::Low && in_array($f->check, self::STRICT_ELEVATED, true)) {
                return new Finding($f->check, Severity::Medium, $f->message, $f->remedy, $f->file, $f->line, $f->code);
            }

            return $f;
        }, $findings);
    }
}
