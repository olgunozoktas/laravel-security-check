<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Console;

use Illuminate\Console\Command;
use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Baseline;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\GitDiff;
use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\ResultCache;
use Olgun\SecurityCheck\Runner;
use Olgun\SecurityCheck\SecurityStandards;
use Olgun\SecurityCheck\Severity;

/**
 * `php artisan security:check`: reads the app and changes nothing (unless `--generate-baseline` or `--cache` is
 * explicitly requested). Exit 1 when a finding is at or above --fail-on (default: medium), else 0; exit 2 for a wrong
 * option.
 */
final class SecurityCheckCommand extends Command
{
    protected $signature = 'security:check
        {--only= : Comma-separated groups (config, database, code, livewire, alpine, frontend, dependencies) or check names}
        {--except= : Comma-separated groups or check names to exclude}
        {--fail-on=medium : The lowest severity that exits 1: high, medium, low or info}
        {--format=text : Output format: text, json, sarif, github, markdown or junit}
        {--json : Shorthand for --format=json}
        {--strict : Enable strict security checks, elevate defense-in-depth severities, and require reasons on inline ignores}
        {--offline : Skip checks that require network access (composer audit, npm audit)}
        {--diff= : Scan only files changed against this git ref (e.g. origin/dev)}
        {--staged : Scan only git-staged files}
        {--baseline= : Path to a baseline JSON file of accepted findings}
        {--generate-baseline= : Write current findings to a baseline JSON file and exit 0}
        {--cache : Reuse cached per-file results for unchanged files}
        {--profile : Print slowest checks and cache hit/miss stats}
        {--explain= : Explain a specific check (CWE, OWASP, vulnerable and fixed examples) and exit}
        {--list : List every discovered security check and exit}';

    protected $description = 'Check the app for security problems, without AI and without changing anything';

    public function handle(Runner $runner): int
    {
        $base = rtrim($this->laravel->basePath(), '/');
        $strict = (bool) $this->option('strict');
        $offline = (bool) $this->option('offline');

        $onlyFiles = null;
        $diffRef = $this->option('diff');
        $staged = (bool) $this->option('staged');
        if ($staged || (is_string($diffRef) && $diffRef !== '')) {
            $onlyFiles = GitDiff::changedFiles($base, is_string($diffRef) ? $diffRef : null, $staged);
            if ($onlyFiles === null) {
                $this->error('Unable to resolve changed files via git.');

                return 2;
            }
            if ($onlyFiles === []) {
                // Said on stderr, so --format=json/sarif stays valid. 0 changed files is no pass for unseen code.
                $this->getOutput()->getErrorStyle()->writeln('<comment>0 files changed, so nothing was scanned (check the ref, or the checked-out branch).</comment>');
            }
        }

        $context = new Context($this->laravel, $offline, $strict, $onlyFiles);

        $explain = $this->option('explain');
        if (is_string($explain) && $explain !== '') {
            $check = $runner->findCheck($context, $explain);
            if ($check === null) {
                $this->error("Unknown security check: {$explain}. Run --list to see available checks.");

                return 2;
            }
            $this->line(SecurityStandards::formatExplain($check));

            return 0;
        }

        if ($this->option('list')) {
            foreach ($runner->listChecks($context) as $check) {
                $summary = $check instanceof BaseCheck ? $check->summary() : '';
                $cwe = SecurityStandards::cwe($check->name()) ?? '';
                $this->line(sprintf('%-13s %-30s %-9s %s', $check->group(), $check->name(), $cwe, $summary));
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

        $cache = null;
        if ($this->option('cache')) {
            $cacheRel = (string) $context->config('security-check.cache_path', 'storage/framework/cache/security-check.json');
            $cachePath = str_starts_with($cacheRel, '/') ? $cacheRel : $base.'/'.$cacheRel;
            $cache = new ResultCache($cachePath, $context->cacheFingerprint());
        }

        $genBaseline = $this->option('generate-baseline');
        if (is_string($genBaseline) && $genBaseline !== '') {
            $target = str_starts_with($genBaseline, '/') ? $genBaseline : $base.'/'.$genBaseline;
            $report = $runner->run($context, $only, $except, null, $cache);
            Baseline::write($target, $report->findings());
            $this->info(sprintf('Wrote %d findings to baseline %s.', count($report->findings()), $genBaseline));

            return 0;
        }

        $baseline = null;
        $baselineOpt = $this->option('baseline');
        if (is_string($baselineOpt) && $baselineOpt !== '') {
            $baselinePath = str_starts_with($baselineOpt, '/') ? $baselineOpt : $base.'/'.$baselineOpt;
            if (! is_file($baselinePath)) {
                $this->error("Baseline file not found: $baselineOpt");

                return 2;
            }
            $baseline = Baseline::load($baselinePath);
        }

        $report = $runner->run($context, $only, $except, $baseline, $cache);
        $this->line($report->format($format));
        if ($this->option('profile')) {
            if (in_array($format, ['json', 'sarif', 'junit'], true)) {
                $this->getOutput()->getErrorStyle()->writeln($report->profileText());
            } else {
                $this->line($report->profileText());
            }
        }

        return $report->failsAt($floor) ? 1 : 0;
    }
}
