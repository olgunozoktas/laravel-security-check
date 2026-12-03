<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Dependencies;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Insecure Composer/npm repository transport (http://, git://, secure-http: false) or missing application lockfiles. */
final class DependencyLockfiles extends BaseCheck
{
    public function group(): string { return 'dependencies'; }

    public function applies(Context $context): bool
    {
        return $context->files->exists('composer.json') || $context->files->exists('package.json');
    }

    public function run(Context $context): array
    {
        $out = [];

        $composer = $context->composerJson();
        if ($composer !== []) {
            if (($composer['config']['secure-http'] ?? true) === false) {
                $out[] = $this->finding(
                    Severity::High,
                    'composer.json sets config.secure-http to false: Composer downloads packages over unencrypted HTTP.',
                    'Remove "secure-http": false and use https:// for every Composer repository.',
                    'composer.json',
                );
            }
            foreach ((array) ($composer['repositories'] ?? []) as $repo) {
                $url = is_array($repo) ? (string) ($repo['url'] ?? '') : '';
                if (preg_match('/^(?:http|git):\/\//i', $url) === 1 && ! preg_match('/^http:\/\/(?:localhost|127\.0\.0\.1)(?::|\/|$)/i', $url)) {
                    $out[] = $this->finding(
                        Severity::High,
                        "composer.json fetches packages from an unencrypted repository URL ($url).",
                        'Switch the repository URL to https:// so package downloads cannot be tampered with in transit.',
                        'composer.json',
                        null,
                        $url,
                    );
                }
            }
            if ($context->files->exists('artisan') && ! $context->files->exists('composer.lock')) {
                $out[] = $this->finding(
                    Severity::Low,
                    'No composer.lock found in this Laravel application: deploys are not reproducible and composer audit --locked cannot run.',
                    'Commit composer.lock to the application repository.',
                    'composer.json',
                );
            }
        }

        $pkg = $context->packageJson();
        if ($pkg !== []) {
            foreach (['dependencies', 'devDependencies', 'optionalDependencies'] as $section) {
                foreach ((array) ($pkg[$section] ?? []) as $name => $ver) {
                    $ver = (string) $ver;
                    if (preg_match('/^(?:http|git):\/\//i', $ver) === 1) {
                        $out[] = $this->finding(
                            Severity::High,
                            "package.json installs \"$name\" over an unencrypted transport ($ver).",
                            'Use an https:// URL or a pinned npm registry version.',
                            'package.json',
                            null,
                            "$name: $ver",
                        );
                    }
                }
            }
            $hasDeps = ! empty($pkg['dependencies']) || ! empty($pkg['devDependencies']);
            $hasLock = $context->files->exists('package-lock.json')
                || $context->files->exists('pnpm-lock.yaml')
                || $context->files->exists('yarn.lock')
                || $context->files->exists('bun.lock')
                || $context->files->exists('bun.lockb');
            if ($hasDeps && ! $hasLock) {
                $out[] = $this->finding(
                    Severity::Low,
                    'package.json lists dependencies without a committed JS lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock or bun.lock).',
                    'Commit your package manager lockfile so builds are reproducible and npm/pnpm audit can verify exact versions.',
                    'package.json',
                );
            }
        }

        return $out;
    }
}
