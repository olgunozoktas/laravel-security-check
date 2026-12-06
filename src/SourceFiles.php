<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * The app's own source files: the file list of a scan (optionally restricted to an explicit `$onlyFiles` set for
 * `--diff` / `--staged`, without large and minified files), and the one entry that each check reaches as
 * `$context->files`. A Facade: the views of one file are in `SourceViews`, the line matches in `SourceGrep`.
 */
final class SourceFiles
{
    private const SKIP_SUFFIXES = ['.min.js', '.min.mjs', '.min.cjs', '.min.css', '.d.ts', '.map'];

    /** A file over this size is data, not code: it is skipped and counted. */
    public const MAX_BYTES = 1_000_000;

    /** @var array<string, list<string>> */
    private array $lists = [];

    /** @var array<string, true> */
    private array $large = [];

    /** @var array<string, bool> */
    private array $minified = [];

    private readonly SourceTree $tree;

    private readonly SourceViews $views;

    private readonly SourceGrep $grep;

    /** @param list<string>|null $onlyFiles when non-null, restricts list() to these relative paths (`--diff`/`--staged`) */
    public function __construct(
        private readonly string $base,
        private readonly ?array $onlyFiles = null,
    ) {
        $this->tree = new SourceTree($base);
        $this->views = new SourceViews($base);
        $this->grep = new SourceGrep($this->views);
    }

    /**
     * Relative paths of the files under `$dirs` whose names end with one of `$suffixes`.
     *
     * @param  list<string>  $dirs
     * @param  list<string>  $suffixes
     * @return list<string>
     */
    public function list(array $dirs, array $suffixes, bool $skipMinified = false): array
    {
        $key = implode(',', $dirs).'|'.implode(',', $suffixes).'|'.($skipMinified ? '1' : '0');
        if (isset($this->lists[$key])) {
            return $this->lists[$key];
        }

        if ($this->onlyFiles !== null) {
            return $this->lists[$key] = $this->filterExplicitFiles($dirs, $suffixes, $skipMinified);
        }

        $out = [];
        foreach ($dirs as $dir) {
            foreach ($this->tree->files($dir) as [$relative, $size]) {
                if ($size > self::MAX_BYTES) {
                    $this->large[$relative] = true;

                    continue;
                }
                if ($skipMinified && $this->hasSkipSuffix($relative)) {
                    continue;
                }
                if (! $this->hasAnySuffix($relative, $suffixes)) {
                    continue;
                }
                if ($skipMinified && $this->looksMinified($relative, $size)) {
                    continue;
                }
                $out[] = $relative;
            }
        }
        sort($out);

        return $this->lists[$key] = array_values(array_unique($out));
    }

    /**
     * Like list(), but never restricted by `--diff`/`--staged`: for a check that must read the unchanged files that a
     * changed file depends on (a controller that uses a changed form request).
     *
     * @param  list<string>  $dirs
     * @param  list<string>  $suffixes
     * @return list<string>
     */
    public function listAll(array $dirs, array $suffixes): array
    {
        $out = [];
        foreach ($dirs as $dir) {
            foreach ($this->tree->files($dir) as [$relative, $size]) {
                if ($size <= self::MAX_BYTES && $this->hasAnySuffix($relative, $suffixes)) {
                    $out[] = $relative;
                }
            }
        }
        sort($out);

        return array_values(array_unique($out));
    }

    public function text(string $relative): string { return $this->views->text($relative); }

    /** Fast SHA-1 of a file on disk for ResultCache lookup without inflating memory. */
    public function sha1(string $relative): string { return $this->views->sha1($relative); }

    /** @return list<string> */
    public function lines(string $relative): array { return $this->views->lines($relative); }

    /** Returns the raw 1-based line text for finding display. */
    public function line(string $relative, int $line): string { return $this->views->line($relative, $line); }

    /** PHP source with comments stripped (line numbers preserved, strings kept). */
    public function phpText(string $relative): string { return $this->views->phpText($relative); }

    /** @return list<string> */
    public function phpLines(string $relative): array { return $this->views->phpLines($relative); }

    /** @return array<int, array<string, true>> intra-method request taint map (single-file hot cache) */
    public function phpTaint(string $relative): array { return $this->views->phpTaint($relative); }

    /** PHP source with comments AND plain string literal interiors stripped (quotes and line numbers preserved). */
    public function phpCodeText(string $relative): string { return $this->views->phpCodeText($relative); }

    /** @return list<int> 1-based lines where a real PHP backtick shell expression holds a variable */
    public function phpBacktickLines(string $relative): array { return $this->views->phpBacktickLines($relative); }

    /** @return list<string> */
    public function phpCodeLines(string $relative): array { return $this->views->phpCodeLines($relative); }

    /** Blade source with `{{-- ... --}}` comments stripped (line numbers preserved). */
    public function bladeText(string $relative): string { return $this->views->bladeText($relative); }

    /** @return list<string> */
    public function bladeLines(string $relative): array { return $this->views->bladeLines($relative); }

    /** JS/TS/JSX/TSX/Vue/Svelte source with comments stripped (line numbers preserved). */
    public function jsText(string $relative): string { return $this->views->jsText($relative); }

    /** @return list<string> */
    public function jsLines(string $relative): array { return $this->views->jsLines($relative); }

    /** @return array<int, string> real comment text per 1-based line number */
    public function commentsByLine(string $relative): array { return $this->views->commentsByLine($relative); }

    /** Mark a file as inspected (used on ResultCache hits so files_read stays honest). */
    public function markSeen(string $relative): void { $this->views->markSeen($relative); }

    /** How many unique files the checks read. */
    public function count(): int { return $this->views->count(); }

    /** The shared reads and views of this scan (see `SharedWork`). */
    public function sharedWork(): SharedWork { return $this->views->sharedWork(); }

    /** All shared nanoseconds so far: file reads and parsed views (see `SourceViews::sharedNs()`). */
    public function sharedNs(): int { return $this->views->sharedNs(); }

    /** @return array{reads: int, tokenizer: int} */
    public function sharedTimes(): array { return $this->views->sharedTimes(); }

    /**
     * @param  list<string>  $files
     * @return list<array{0: string, 1: int, 2: string}>
     */
    public function grep(array $files, string $pattern): array { return $this->grep->grep($files, $pattern); }

    /**
     * @param  list<string>  $files
     * @return list<array{0: string, 1: int, 2: string}>
     */
    public function grepPhp(array $files, string $pattern, bool $stripStrings = false): array { return $this->grep->grepPhp($files, $pattern, $stripStrings); }

    /**
     * @param  list<string>  $files
     * @return list<array{0: string, 1: int, 2: string}>
     */
    public function grepBlade(array $files, string $pattern): array { return $this->grep->grepBlade($files, $pattern); }

    /**
     * @param  list<string>  $files
     * @return list<array{0: string, 1: int, 2: string}>
     */
    public function grepJs(array $files, string $pattern): array { return $this->grep->grepJs($files, $pattern); }

    public function exists(string $relative): bool
    {
        return file_exists($this->base.'/'.$relative);
    }

    /** True when `--diff` / `--staged` narrowed the file set. */
    public function isFiltered(): bool
    {
        return $this->onlyFiles !== null;
    }

    /** How many files were skipped as larger than MAX_BYTES. */
    public function largeCount(): int
    {
        return count($this->large);
    }

    /**
     * @param  list<string>  $dirs
     * @param  list<string>  $suffixes
     * @return list<string>
     */
    private function filterExplicitFiles(array $dirs, array $suffixes, bool $skipMinified): array
    {
        $out = [];
        foreach ($this->onlyFiles ?? [] as $relative) {
            $full = $this->base.'/'.$relative;
            if (! is_file($full) || $this->isSkippedPath($relative)) {
                continue;
            }
            $underDir = false;
            foreach ($dirs as $dir) {
                if ($dir === '' || str_starts_with($relative, rtrim($dir, '/').'/')) {
                    $underDir = true;
                    break;
                }
            }
            if (! $underDir || ! $this->hasAnySuffix($relative, $suffixes)) {
                continue;
            }
            $size = (int) @filesize($full);
            if ($size > self::MAX_BYTES) {
                $this->large[$relative] = true;

                continue;
            }
            if ($skipMinified && ($this->hasSkipSuffix($relative) || $this->looksMinified($relative, $size))) {
                continue;
            }
            $out[] = $relative;
        }
        sort($out);

        return array_values(array_unique($out));
    }

    private function isSkippedPath(string $relative): bool
    {
        foreach (SourceTree::SKIP_PREFIXES as $prefix) {
            if (str_starts_with($relative, $prefix)) {
                return true;
            }
        }
        foreach (explode('/', $relative) as $segment) {
            if (in_array($segment, SourceTree::SKIP_DIRS, true)) {
                return true;
            }
        }

        return false;
    }

    /** @param list<string> $suffixes */
    private function hasAnySuffix(string $relative, array $suffixes): bool
    {
        foreach ($suffixes as $suffix) {
            if (str_ends_with($relative, $suffix)) {
                return true;
            }
        }

        return false;
    }

    private function hasSkipSuffix(string $relative): bool
    {
        $lower = strtolower($relative);
        foreach (self::SKIP_SUFFIXES as $suffix) {
            if (str_ends_with($lower, $suffix)) {
                return true;
            }
        }

        return false;
    }

    private function looksMinified(string $relative, int $size): bool
    {
        return $this->minified[$relative] ??= $this->sampleLooksMinified($relative, $size);
    }

    private function sampleLooksMinified(string $relative, int $size): bool
    {
        if ($size < 4096) {
            return false;
        }
        if (! preg_match('/\.(?:m?c?js)$/i', $relative)) {
            return false;
        }
        $sample = (string) @file_get_contents($this->base.'/'.$relative, false, null, 0, 8192);
        $newlines = substr_count($sample, "\n");

        return $newlines < 10 && strlen($sample) / max(1, $newlines) > 500;
    }
}
