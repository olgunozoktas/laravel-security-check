<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

use FilesystemIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ReflectionClass;
use SplFileInfo;
use Throwable;

/**
 * Finds every check on disk (`src/Checks/**` and `security-check.checks_path`) and executes them.
 *
 * Uses a single-pass Visitor loop for checks implementing FileCheck so each source file is read and tokenized once
 * across all matching checks (with optional ResultCache reuse on unchanged files).
 */
final class CheckRegistry
{
    /** @return list<Check> */
    public function all(Context $context): array
    {
        $classes = $this->discover(__DIR__.'/Checks', 'Olgun\\SecurityCheck\\Checks');
        $own = (string) $context->config('security-check.checks_path', 'app/SecurityChecks');
        $classes = [...$classes, ...$this->discover($context->base().'/'.$own, (string) $context->config('security-check.checks_namespace', 'App\\SecurityChecks'))];

        $checks = [];
        foreach ($classes as $class) {
            try {
                $instance = $context->app->make($class);
            } catch (Throwable) {
                continue;
            }
            if ($instance instanceof Check) {
                $checks[] = $instance;
            }
        }
        usort($checks, static fn (Check $a, Check $b): int => [$a->group(), $a->name()] <=> [$b->group(), $b->name()]);

        return $checks;
    }

    /** @return list<class-string> */
    private function discover(string $dir, string $namespace): array
    {
        if (! is_dir($dir)) {
            return [];
        }
        $out = [];
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)) as $file) {
            if (! $file instanceof SplFileInfo || $file->getExtension() !== 'php') {
                continue;
            }
            $relative = substr($file->getPathname(), strlen($dir) + 1, -4);
            $class = $namespace.'\\'.str_replace('/', '\\', $relative);
            if (! class_exists($class)) {
                require_once $file->getPathname();
            }
            if (class_exists($class) && ! (new ReflectionClass($class))->isAbstract() && is_subclass_of($class, Check::class)) {
                $out[] = $class;
            }
        }
        sort($out);

        return $out;
    }

    /**
     * Runs the checks: [findings, skipped check names].
     *
     * @param  list<Check>  $checks
     * @return array{0: list<Finding>, 1: list<string>}
     */
    public function run(array $checks, Context $context, ?ResultCache $cache = null): array
    {
        $findings = [];
        $skipped = [];
        /** @var array<string, list<FileCheck>> $fileBuckets */
        $fileBuckets = [];
        /** @var list<Check> $otherChecks */
        $otherChecks = [];

        foreach ($checks as $check) {
            try {
                if ($context->offline && $check instanceof BaseCheck && $check->requiresNetwork()) {
                    $skipped[] = $check->name();

                    continue;
                }
                if (! $check->applies($context)) {
                    $skipped[] = $check->name();

                    continue;
                }
                if ($check instanceof FileCheck) {
                    foreach ($check->files($context) as $file) {
                        $fileBuckets[$file][] = $check;
                    }
                } else {
                    if ($context->onlyFiles !== null && $check instanceof BaseCheck && ! $check->appliesToDiff($context->onlyFiles)) {
                        $skipped[] = $check->name();

                        continue;
                    }
                    $otherChecks[] = $check;
                }
            } catch (Throwable $e) {
                $findings[] = new Finding($check->name(), Severity::Medium, 'The check failed: '.$e->getMessage(), 'Report it; this check did not run, so it proves nothing.');
            }
        }

        // Visitor pass: visit each file once across all FileChecks while its raw/masked/taint views stay hot in memory.
        ksort($fileBuckets);
        foreach ($fileBuckets as $file => $fileChecks) {
            $checksKey = implode(',', array_map(static fn (FileCheck $c): string => $c->name(), $fileChecks));
            $fileHash = $cache !== null ? $context->files->sha1($file) : '';

            if ($cache !== null && $fileHash !== '') {
                $cached = $cache->get($file, $fileHash, $checksKey);
                if ($cached !== null) {
                    $context->files->markSeen($file);
                    array_push($findings, ...$cached);

                    continue;
                }
            }

            $fileFindings = [];
            foreach ($fileChecks as $check) {
                try {
                    array_push($fileFindings, ...$check->checkFile($file, $context));
                } catch (Throwable $e) {
                    $fileFindings[] = new Finding($check->name(), Severity::Medium, 'The check failed: '.$e->getMessage(), 'Report it; this check did not run, so it proves nothing.', $file);
                }
            }
            if ($cache !== null && $fileHash !== '') {
                $cache->put($file, $fileHash, $checksKey, $fileFindings);
            }
            array_push($findings, ...$fileFindings);
        }

        if ($cache !== null) {
            $cache->persist();
        }

        // Non-file checks (config, routes, Livewire multi-file, composer/npm audit).
        foreach ($otherChecks as $check) {
            try {
                array_push($findings, ...$check->run($context));
            } catch (Throwable $e) {
                $findings[] = new Finding($check->name(), Severity::Medium, 'The check failed: '.$e->getMessage(), 'Report it; this check did not run, so it proves nothing.');
            }
        }

        usort($findings, static fn (Finding $a, Finding $b): int => [$b->severity->rank(), $a->check, $a->file ?? '', $a->line ?? 0] <=> [$a->severity->rank(), $b->check, $b->file ?? '', $b->line ?? 0]);

        return [$findings, $skipped];
    }
}
