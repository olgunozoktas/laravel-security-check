<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

use FilesystemIterator;
use RecursiveCallbackFilterIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

/**
 * One directory walk per root for the whole run. A later request for a folder inside a walked root is served from
 * that walk, so `app/` is read from disk once, not once for each check that lists it. A folder whose walk could differ
 * (a skipped name, a skipped prefix, a symbolic link, or an unusual path) is walked on its own.
 */
final class SourceTree
{
    public const SKIP_DIRS = [
        'vendor', 'node_modules', 'storage', '.git', 'dist', 'build',
        '.next', '.nuxt', '.output', 'coverage', '.phpunit.cache',
    ];

    public const SKIP_PREFIXES = ['bootstrap/cache/', 'public/build/'];

    /** @var array<string, list<array{0: string, 1: int}>> */
    private array $walks = [];

    private int $diskWalks = 0;

    public function __construct(private readonly string $base) {}

    /**
     * Every file under `$dir` (relative to the base) as [relative path, size in bytes], in walk order.
     *
     * @return list<array{0: string, 1: int}>
     */
    public function files(string $dir): array
    {
        if (isset($this->walks[$dir])) {
            return $this->walks[$dir];
        }
        $derived = $this->fromAncestor($dir);
        if ($derived !== null) {
            return $this->walks[$dir] = $derived;
        }

        return $this->walks[$dir] = $this->walk($dir);
    }

    /** How many directory walks touched the disk (the rest came from the cache). */
    public function diskWalks(): int
    {
        return $this->diskWalks;
    }

    /** @return list<array{0: string, 1: int}>|null */
    private function fromAncestor(string $dir): ?array
    {
        if (preg_match('#^[A-Za-z0-9_\-][A-Za-z0-9_.\-]*(?:/[A-Za-z0-9_\-][A-Za-z0-9_.\-]*)*$#', $dir) !== 1) {
            return null;
        }
        $segments = explode('/', $dir);
        for ($n = count($segments) - 1; $n >= 0; $n--) {
            $ancestor = implode('/', array_slice($segments, 0, $n));
            if (! isset($this->walks[$ancestor]) || ! $this->sameSubtree($segments, $n)) {
                continue;
            }
            $prefix = $dir.'/';
            $out = [];
            foreach ($this->walks[$ancestor] as $entry) {
                if (str_starts_with($entry[0], $prefix)) {
                    $out[] = $entry;
                }
            }

            return $out;
        }

        return null;
    }

    /**
     * True when the ancestor walk entered every folder from segment `$from` down to the last one, as a direct walk
     * of the last folder would: no skipped name, no skipped prefix, no symbolic link on the way.
     *
     * @param  list<string>  $segments
     */
    private function sameSubtree(array $segments, int $from): bool
    {
        $count = count($segments);
        for ($k = $from; $k < $count; $k++) {
            $rel = implode('/', array_slice($segments, 0, $k + 1));
            if (in_array($segments[$k], self::SKIP_DIRS, true) || is_link($this->base.'/'.$rel)) {
                return false;
            }
            foreach (self::SKIP_PREFIXES as $skip) {
                if (str_starts_with($rel.'/', $skip)) {
                    return false;
                }
            }
        }

        return true;
    }

    /** @return list<array{0: string, 1: int}> */
    private function walk(string $dir): array
    {
        $root = $dir === '' ? $this->base : $this->base.'/'.$dir;
        if (! is_dir($root)) {
            return [];
        }
        $this->diskWalks++;
        $baseLen = strlen($this->base);
        $filter = new RecursiveCallbackFilterIterator(
            new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
            static function (SplFileInfo $entry) use ($baseLen): bool {
                if (! $entry->isDir()) {
                    return true;
                }
                if (in_array($entry->getFilename(), self::SKIP_DIRS, true)) {
                    return false;
                }
                $rel = ltrim(substr($entry->getPathname(), $baseLen), '/').'/';
                foreach (self::SKIP_PREFIXES as $prefix) {
                    if (str_starts_with($rel, $prefix)) {
                        return false;
                    }
                }

                return true;
            },
        );
        $out = [];
        foreach (new RecursiveIteratorIterator($filter) as $file) {
            if (! $file instanceof SplFileInfo || ! $file->isFile()) {
                continue;
            }
            $out[] = [ltrim(substr($file->getPathname(), $baseLen), '/'), (int) $file->getSize()];
        }

        return $out;
    }
}
