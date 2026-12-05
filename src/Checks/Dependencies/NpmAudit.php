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
 * The audit runs in an `AuditFolder`, never in the scanned repository.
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

    /**
     * The audit runs in an `AuditFolder`, so no setting of the scanned repository reaches the package manager. These
     * settings also stop Yarn from starting a `yarnPath` release, Corepack from reading a `.corepack.env`, pinning
     * `packageManager` or waiting at a download prompt, and pnpm from switching to the `packageManager` version.
     */
    private const SAFE_ENV = [
        'YARN_IGNORE_PATH' => '1',
        'COREPACK_ENABLE_AUTO_PIN' => '0',
        'COREPACK_ENABLE_STRICT' => '0',
        'COREPACK_ENABLE_DOWNLOAD_PROMPT' => '0',
        'COREPACK_ENV_FILE' => '0',
        'npm_config_manage_package_manager_versions' => 'false',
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

        $manifest = $context->files->exists('package.json') ? json_decode($context->files->text('package.json'), true) : [];
        $manifest = is_array($manifest) ? $manifest : [];
        if (! $this->registryVersion($manifest)) {
            return [$this->finding(Severity::Info, "$tool audit did not run: the packageManager value in package.json is not a registry version, so Corepack would download and run a release that the scanned repository chooses.", "Run $command yourself in a repository that you trust, or in CI.", $lockfile)];
        }

        $binary = trim((string) @shell_exec('command -v '.$tool.' 2>/dev/null'));
        if ($binary === '') {
            return [$this->finding(Severity::Info, "$tool audit did not run: $tool is not on the PATH.", "Install $tool, or run $command in CI.", $lockfile)];
        }
        $problem = AuditFolder::lockfileProblem($context->base().'/'.$lockfile);
        if ($problem !== null) {
            return [$this->finding(Severity::Info, "$tool audit did not run: $problem.", "Run $command yourself in a repository that you trust, or in CI.", $lockfile)];
        }
        $folder = AuditFolder::create($context->base(), $lockfile, $manifest);
        if ($folder === null) {
            return [$this->finding(Severity::Info, "$tool audit did not run: no audit folder could be made where only this user can write (the cache folder or a private temp folder).", 'Set XDG_CACHE_HOME to a folder that only this user can write, or run '.$command.' in CI.', $lockfile)];
        }
        try {
            $result = Process::path($folder)->timeout(90)->env(self::SAFE_ENV + $this->rootEnv($tool, $folder))->run([$binary, ...$args]);
        } finally {
            AuditFolder::remove($folder);
        }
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

    /**
     * The audit folder is the project root: npm and pnpm do not look in the parent folders for a workspace root (a
     * `package.json` with `workspaces`, a `pnpm-workspace.yaml`) and its settings.
     *
     * @return array<string, string>
     */
    private function rootEnv(string $tool, string $folder): array
    {
        return match ($tool) {
            'npm' => ['npm_config_workspaces' => 'false'],
            'pnpm' => ['NPM_CONFIG_WORKSPACE_DIR' => $folder],
            default => [],
        };
    }

    /**
     * Corepack downloads and starts the release that `packageManager` names: only a plain registry version
     * (`yarn@4.5.1`, also with a `+sha512.` hash) is safe, never a URL or a path.
     */
    private function registryVersion(array $manifest): bool
    {
        $pinned = $manifest['packageManager'] ?? null;

        return $pinned === null || (is_string($pinned) && preg_match('/^(?:npm|pnpm|yarn|bun)@\d+\.\d+\.\d+(?:-[\w.]+)?(?:\+[\w.]+)?$/', $pinned) === 1);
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
            'pnpm' => ['audit', '--prod', '--json', '--ignore-pnpmfile'],
            'yarn' => str_contains((string) @file_get_contents($context->base().'/'.$lockfile, false, null, 0, 200), 'yarn lockfile v1')
                ? ['audit', '--groups', 'dependencies', '--json']
                : ['npm', 'audit', '--environment', 'production', '--json'],
            'bun' => ['audit', '--production', '--json'],
        };
    }
}
