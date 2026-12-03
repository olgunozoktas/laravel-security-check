<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Console;

use Illuminate\Console\Command;
use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\Runner;
use Olgun\SecurityCheck\Severity;

/**
 * `php artisan security:check`: reads the app and changes nothing. Exit 1 when a finding is at or above --fail-on
 * (default: medium), else 0; exit 2 for a wrong option.
 */
final class SecurityCheckCommand extends Command
{
    protected $signature = 'security:check
        {--only= : Comma-separated groups (config, database, code, livewire, alpine, frontend, dependencies) or check names}
        {--except= : Comma-separated groups or check names to exclude}
        {--fail-on=medium : The lowest severity that exits 1: high, medium, low or info}
        {--format=text : Output format: text, json, sarif or github}
        {--json : Shorthand for --format=json}
        {--offline : Skip checks that require network access (composer audit, npm audit)}
        {--list : List every discovered security check and exit}';

    protected $description = 'Check the app for security problems, without AI and without changing anything';

    public function handle(Runner $runner): int
    {
        $context = new Context($this->laravel, (bool) $this->option('offline'));

        if ($this->option('list')) {
            foreach ($runner->listChecks($context) as $check) {
                $summary = $check instanceof BaseCheck ? $check->summary() : '';
                $this->line(sprintf('%-13s %-30s %s', $check->group(), $check->name(), $summary));
            }

            return 0;
        }

        $floor = Severity::tryFrom((string) $this->option('fail-on'));
        if ($floor === null) {
            $this->error('--fail-on must be high, medium, low or info.');

            return 2;
        }

        $format = $this->option('json') ? 'json' : strtolower((string) $this->option('format'));
        if (! in_array($format, Report::FORMATS, true)) {
            $this->error('--format must be one of: '.implode(', ', Report::FORMATS).'.');

            return 2;
        }

        $only = array_values(array_filter(array_map('trim', explode(',', (string) $this->option('only')))));
        $except = array_values(array_filter(array_map('trim', explode(',', (string) $this->option('except')))));

        $report = $runner->run($context, $only, $except);
        $this->line($report->format($format));

        return $report->failsAt($floor) ? 1 : 0;
    }
}
