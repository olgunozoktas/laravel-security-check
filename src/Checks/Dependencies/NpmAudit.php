<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Dependencies;

use Illuminate\Support\Facades\Process;
use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/**
 * Installed production JavaScript/React/Vue packages with a known advisory, from the audit command of the package
 * manager whose lockfile the app has: npm, pnpm, Yarn or Bun.
 *
 * Strategy in its simplest form: the lockfile chooses the command and the `JsAuditReport` reader of its JSON answer.
 */
final class NpmAudit extends BaseCheck
{
    /** The lockfiles in the order of choice, and their package manager. */
    private const LOCKFILES = [
        'package-lock.json' => 'npm',
        'pnpm-lock.yaml' => 'pnpm',
        'yarn.lock' => 'yarn',
        'bun.lock' => 'bun',
        'bun.lockb' => 'bun',
    ];

    public function group(): string { return 'dependencies'; }

    public function requiresNetwork(): bool { return true; }

    public function applies(Context $context): bool
    {
        return $this->lockfile($context) !== null;
    }

    public function run(Context $context): array
    {
        $lockfile = $this->lockfile($context);
        if ($lockfile === null) {
            return [];
        }
        $tool = self::LOCKFILES[$lockfile];
        $args = $this->auditArguments($tool, $context, $lockfile);
        $command = $tool.' '.implode(' ', $args);

        $binary = trim((string) @shell_exec('command -v '.$tool.' 2>/dev/null'));
        if ($binary === '') {
            return [$this->finding(Severity::Info, "$tool audit did not run: $tool is not on the PATH.", "Install $tool, or run $command in CI.", $lockfile)];
        }
        $result = Process::path($context->base())->timeout(90)->run([$binary, ...$args]);
        $packages = match ($tool) {
            'npm' => JsAuditReport::npm($result->output()),
            'pnpm' => JsAuditReport::pnpm($result->output()),
            'yarn' => JsAuditReport::yarn($result->output(), $result->successful()),
            'bun' => JsAuditReport::bun($result->output()),
        };
        if ($packages === null) {
            return [$this->finding(Severity::Info, "$tool audit did not answer (no network?): JS dependencies were not checked.", "Run $command when network access is available, or in CI.", $lockfile, null, trim($result->errorOutput()))];
        }

        $out = [];
        foreach ($packages as $p) {
            $sev = match (strtolower($p['severity'])) {
                'critical', 'high' => Severity::High,
                'low', 'info' => Severity::Low,
                default => Severity::Medium,
            };
            $summary = $p['titles'] === [] ? 'a known vulnerability' : implode('; ', array_slice($p['titles'], 0, 2));
            $out[] = $this->finding(
                $sev,
                sprintf('npm package %s: %s (range %s).', $p['package'], $summary, $p['range']),
                $tool === 'npm'
                    ? "Update {$p['package']} (npm audit fix or upgrade the parent package) and re-run npm audit --omit=dev."
                    : "Update {$p['package']} (or upgrade the parent package) and re-run $command.",
                $lockfile,
            );
        }

        return $out;
    }

    /** The first lockfile of LOCKFILES that the app has. */
    private function lockfile(Context $context): ?string
    {
        foreach (array_keys(self::LOCKFILES) as $file) {
            if ($context->files->exists($file)) {
                return $file;
            }
        }

        return null;
    }

    /**
     * Production packages only. Yarn 1 writes `# yarn lockfile v1` at the top of `yarn.lock`; Yarn 2+ (Berry) has
     * `yarn npm audit`.
     *
     * @return list<string>
     */
    private function auditArguments(string $tool, Context $context, string $lockfile): array
    {
        return match ($tool) {
            'npm' => ['audit', '--omit=dev', '--json'],
            'pnpm' => ['audit', '--prod', '--json'],
            'yarn' => str_contains((string) @file_get_contents($context->base().'/'.$lockfile, false, null, 0, 200), 'yarn lockfile v1')
                ? ['audit', '--groups', 'dependencies', '--json']
                : ['npm', 'audit', '--environment', 'production', '--json'],
            'bun' => ['audit', '--production', '--json'],
        };
    }
}
