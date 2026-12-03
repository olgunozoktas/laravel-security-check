<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Dependencies;

use Illuminate\Support\Facades\Process;
use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** `npm audit --omit=dev --json`: installed production JavaScript/React/Vue packages with a known advisory. */
final class NpmAudit extends BaseCheck
{
    public function group(): string { return 'dependencies'; }

    public function requiresNetwork(): bool { return true; }

    public function applies(Context $context): bool
    {
        return $context->files->exists('package-lock.json');
    }

    public function run(Context $context): array
    {
        $npm = trim((string) @shell_exec('command -v npm 2>/dev/null'));
        if ($npm === '') {
            return [$this->finding(Severity::Info, 'npm audit did not run: npm is not on the PATH.', 'Install Node.js/npm, or run npm audit --omit=dev in CI.', 'package-lock.json')];
        }
        $result = Process::path($context->base())->timeout(90)->run([$npm, 'audit', '--omit=dev', '--json']);
        $json = json_decode($result->output(), true);
        if (! is_array($json) || (! isset($json['vulnerabilities']) && ! isset($json['advisories']))) {
            return [$this->finding(Severity::Info, 'npm audit did not answer (no network?): JS dependencies were not checked.', 'Run npm audit --omit=dev when network access is available, or in CI.', 'package-lock.json', null, trim($result->errorOutput()))];
        }

        $out = [];
        foreach ((array) ($json['vulnerabilities'] ?? []) as $package => $vuln) {
            if (! is_array($vuln)) {
                continue;
            }
            $sev = match (strtolower((string) ($vuln['severity'] ?? ''))) {
                'critical', 'high' => Severity::High,
                'low', 'info' => Severity::Low,
                default => Severity::Medium,
            };
            $via = [];
            foreach ((array) ($vuln['via'] ?? []) as $v) {
                if (is_array($v) && isset($v['title'])) {
                    $via[] = $v['title'].(isset($v['url']) ? ' ('.$v['url'].')' : '');
                } elseif (is_string($v)) {
                    $via[] = $v;
                }
            }
            $summary = $via === [] ? 'a known vulnerability' : implode('; ', array_slice($via, 0, 2));
            $out[] = $this->finding(
                $sev,
                sprintf('npm package %s: %s (range %s).', $package, $summary, (string) ($vuln['range'] ?? '*')),
                "Update $package (npm audit fix or upgrade the parent package) and re-run npm audit --omit=dev.",
                'package-lock.json',
            );
        }

        return $out;
    }
}
