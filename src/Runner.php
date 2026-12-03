<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Facade that coordinates check discovery, filtering (`--only`, `--except`, `disabled_checks`, `--offline`),
 * execution, inline/path suppression, timing and report creation for both the Artisan command and standalone CLI.
 */
final class Runner
{
    public function __construct(
        private readonly CheckRegistry $registry = new CheckRegistry(),
        private readonly IgnoreFilter $ignore = new IgnoreFilter(),
    ) {}

    /**
     * @param  list<string>  $only  Groups or check names to include (empty = all)
     * @param  list<string>  $except  Groups or check names to exclude
     */
    public function run(Context $context, array $only = [], array $except = []): Report
    {
        $started = hrtime(true);
        $checks = $this->select($context, $only, $except);
        [$rawFindings, $skipped] = $this->registry->run($checks, $context);
        [$findings, $suppressed] = $this->ignore->filter($rawFindings, $context);
        $durationMs = (int) round((hrtime(true) - $started) / 1_000_000);

        return new Report(
            $findings,
            $skipped,
            count($checks),
            $context->files->count(),
            $context->files->largeCount(),
            $suppressed,
            $durationMs,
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
}
