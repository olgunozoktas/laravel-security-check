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
    /** @var array<string, float> check name => cumulative elapsed ms from the most recent run() */
    private array $lastTimings = [];

    /** @var array{lists: float, reads: float, tokenizer: float} shared ms of the most recent run() */
    private array $lastShared = ['lists' => 0.0, 'reads' => 0.0, 'tokenizer' => 0.0];

    /** @return array<string, float> check name => its own ms (the shared file reads and views are not in it) */
    public function lastTimings(): array
    {
        return $this->lastTimings;
    }

    /**
     * The shared work of the most recent run(), in ms: the file lists and `applies()` before the checks run, the file
     * reads, and the parsed views (tokenizer, comment masks, taint map).
     *
     * @return array{lists: float, reads: float, tokenizer: float}
     */
    public function lastShared(): array
    {
        return $this->lastShared;
    }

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
        /** @var array<string, float> $timingsNs */
        $timingsNs = [];
        // A check's time leaves out the shared work that it was the first to ask for (the file lists, the file reads and
        // the parsed views): SourceViews counts the reads and views, and `--profile` prints each kind as its own line.
        $files = $context->files;
        $sharedStart = $files->sharedTimes();
        $listStart = hrtime(true);
        /** @var array<string, list<FileCheck>> $fileBuckets */
        $fileBuckets = [];
        /** @var list<PostFileCheck> $postFileChecks */
        $postFileChecks = [];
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
                    if ($check instanceof PostFileCheck) {
                        $postFileChecks[] = $check;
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

        $listsNs = (hrtime(true) - $listStart) - ($files->sharedNs() - $sharedStart['reads'] - $sharedStart['tokenizer']);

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
            // One clock read and one shared read per check: the end of one check is the start of the next.
            $t0 = hrtime(true);
            $s0 = $files->sharedNs();
            foreach ($fileChecks as $check) {
                try {
                    array_push($fileFindings, ...$check->checkFile($file, $context));
                } catch (Throwable $e) {
                    $fileFindings[] = new Finding($check->name(), Severity::Medium, 'The check failed: '.$e->getMessage(), 'Report it; this check did not run, so it proves nothing.', $file);
                }
                $t1 = hrtime(true);
                $s1 = $files->sharedNs();
                $name = $check->name();
                $timingsNs[$name] = ($timingsNs[$name] ?? 0.0) + ($t1 - $t0) - ($s1 - $s0);
                $t0 = $t1;
                $s0 = $s1;
            }
            if ($cache !== null && $fileHash !== '') {
                $cache->put($file, $fileHash, $checksKey, $fileFindings);
            }
            array_push($findings, ...$fileFindings);
        }

        if ($cache !== null) {
            $cache->persist();
        }

        // Repository-wide post-file passes (for example git tracked secrets in SecretsInCode).
        foreach ($postFileChecks as $check) {
            $t0 = hrtime(true);
            $s0 = $files->sharedNs();
            try {
                array_push($findings, ...$check->runGlobal($context));
            } catch (Throwable $e) {
                $findings[] = new Finding($check->name(), Severity::Medium, 'The check failed: '.$e->getMessage(), 'Report it; this check did not run, so it proves nothing.');
            }
            $name = $check->name();
            $timingsNs[$name] = ($timingsNs[$name] ?? 0.0) + (hrtime(true) - $t0) - ($files->sharedNs() - $s0);
        }

        // Non-file checks (config, routes, composer/npm audit).
        foreach ($otherChecks as $check) {
            $t0 = hrtime(true);
            $s0 = $files->sharedNs();
            try {
                array_push($findings, ...$check->run($context));
            } catch (Throwable $e) {
                $findings[] = new Finding($check->name(), Severity::Medium, 'The check failed: '.$e->getMessage(), 'Report it; this check did not run, so it proves nothing.');
            }
            $name = $check->name();
            $timingsNs[$name] = ($timingsNs[$name] ?? 0.0) + (hrtime(true) - $t0) - ($files->sharedNs() - $s0);
        }

        arsort($timingsNs);
        $this->lastTimings = array_map(static fn (float $ns): float => round($ns / 1_000_000, 2), $timingsNs);
        $sharedEnd = $files->sharedTimes();
        $this->lastShared = [
            'lists' => round($listsNs / 1_000_000, 2),
            'reads' => round(($sharedEnd['reads'] - $sharedStart['reads']) / 1_000_000, 2),
            'tokenizer' => round(($sharedEnd['tokenizer'] - $sharedStart['tokenizer']) / 1_000_000, 2),
        ];

        usort($findings, static fn (Finding $a, Finding $b): int => [$b->severity->rank(), $a->check, $a->file ?? '', $a->line ?? 0] <=> [$a->severity->rank(), $b->check, $b->file ?? '', $b->line ?? 0]);

        return [$findings, $skipped];
    }
}
